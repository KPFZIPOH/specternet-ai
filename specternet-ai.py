import os
import re
import subprocess
import shutil
from collections import defaultdict
from datetime import datetime
import requests
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, DataTable, Button, Static, Input, Label
from textual import work

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.2"


def run_command(args, timeout=12):
    """Run a local command without a shell; report failures to the caller."""
    try:
        return subprocess.run(args, capture_output=True, text=True,
                              errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{' '.join(args[:2])}: {exc}") from exc


def wifi_interfaces():
    """Find wireless interfaces without depending on NetworkManager."""
    root = "/sys/class/net"
    try:
        return sorted(name for name in os.listdir(root)
                      if os.path.isdir(os.path.join(root, name, "wireless"))
                      or os.path.exists(os.path.join(root, name, "phy80211")))
    except OSError:
        return []


def frequency_channel(freq):
    """Convert common 2.4, 5 and 6 GHz frequencies to channel numbers."""
    try:
        f = int(freq)
        if f == 2484:
            return "14"
        if 2412 <= f <= 2472:
            return str((f - 2407) // 5)
        if f == 5935:
            return "2"
        if 5955 <= f <= 7115:
            return str((f - 5950) // 5)
        if 5000 <= f <= 5895:
            return str((f - 5000) // 5)
    except (ValueError, TypeError):
        pass
    return "?"


def signal_percent(dbm):
    """Approximate display strength: -100 dBm=0%, -50 dBm=100%."""
    try:
        return f"{max(0, min(100, round(2 * (float(dbm) + 100))))}%"
    except (TypeError, ValueError):
        return "?"


def security_label(flags):
    flags = flags.upper()
    if "SAE" in flags and ("PSK" in flags or "WPA2" in flags):
        return "WPA2/WPA3"
    if "SAE" in flags:
        return "WPA3"
    if "WPA2" in flags or "RSN" in flags:
        return "WPA2"
    if "WPA-" in flags or "WPA]" in flags:
        return "WPA"
    if "WEP" in flags:
        return "WEP"
    if "ESS" in flags or not flags:
        return "OPEN"
    return flags[:24]


def parse_wpa_results(output):
    """Parse wpa_cli's tab-delimited scan_results, including SSIDs with spaces."""
    networks = []
    for line in output.splitlines():
        parts = line.split("\t", 4)
        if len(parts) < 5 or not re.fullmatch(r"[0-9a-fA-F:]{17}", parts[0]):
            continue
        bssid, freq, dbm, flags, ssid = parts
        if ssid.startswith("\\x00"):
            ssid = ""
        networks.append((ssid or "<Hidden SSID>", bssid,
                         frequency_channel(freq), signal_percent(dbm),
                         security_label(flags)))
    return networks


def parse_nmcli_results(output):
    """nmcli -t escapes colons, including those in BSSIDs."""
    networks = []
    for line in output.splitlines():
        fields = re.split(r"(?<!\\):", line)
        fields = [f.replace(r"\:", ":").replace(r"\\", "\\") for f in fields]
        if len(fields) < 5:
            continue
        ssid, bssid, chan, signal, sec = fields[:5]
        networks.append((ssid or "<Hidden SSID>", bssid, chan,
                         signal + "%" if signal.isdigit() else signal,
                         sec if sec and sec != "--" else "OPEN"))
    return networks


def get_wifi_networks():
    """Prefer active NetworkManager; otherwise read wpa_supplicant's cached scan.

    Never change the connection or start a network service to perform discovery.
    Returns (networks, backend, diagnostic).
    """
    errors = []
    if shutil.which("nmcli"):
        try:
            state = run_command(["nmcli", "-t", "-f", "RUNNING", "general"], 5)
            if state.returncode == 0 and state.stdout.strip().lower() == "running":
                result = run_command(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY",
                                      "dev", "wifi", "list", "--rescan", "yes"], 20)
                if result.returncode == 0:
                    return parse_nmcli_results(result.stdout), "NetworkManager", ""
                errors.append("nmcli: " + result.stderr.strip()[:130])
        except RuntimeError as exc:
            errors.append(str(exc))
    interfaces = wifi_interfaces()
    if shutil.which("wpa_cli"):
        for iface in interfaces:
            try:
                result = run_command(["wpa_cli", "-i", iface, "scan_results"], 8)
                if result.returncode == 0 and not result.stdout.startswith("FAIL"):
                    rows = parse_wpa_results(result.stdout)
                    if rows:
                        return rows, f"wpa_supplicant ({iface}, cached)", ""
                    errors.append(f"wpa_cli {iface}: no cached scan results")
                else:
                    errors.append(f"wpa_cli {iface}: {result.stderr.strip() or result.stdout.strip()}")
                # Some distributions restrict the supplicant control socket.
                # Noninteractive sudo only; never prompt or modify sudoers.
                if shutil.which("sudo") and os.geteuid() != 0:
                    elevated = run_command(["sudo", "-n", "wpa_cli", "-i", iface, "scan_results"], 8)
                    if elevated.returncode == 0 and not elevated.stdout.startswith("FAIL"):
                        rows = parse_wpa_results(elevated.stdout)
                        if rows:
                            return rows, f"wpa_supplicant ({iface}, cached)", ""
            except RuntimeError as exc:
                errors.append(str(exc))
    # iw scans can return EBUSY while the interface is associated. Do not force
    # a disconnect, reset the interface, or restart its managing service.
    if shutil.which("iw"):
        for iface in interfaces:
            try:
                result = run_command(["iw", "dev", iface, "scan"], 15)
                if result.returncode == 0:
                    rows = parse_iw_results(result.stdout)
                    if rows:
                        return rows, f"iw ({iface})", ""
                else:
                    errors.append(f"iw {iface}: {result.stderr.strip()[:100]}")
            except RuntimeError as exc:
                errors.append(str(exc))
    detail = "; ".join(e for e in errors if e)
    if not interfaces:
        detail = "No wireless interface found in /sys/class/net. " + detail
    return [], "unavailable", detail or "No Wi-Fi scan results available"


def parse_iw_results(output):
    """Parse the common iw scan format when no manager can supply results."""
    networks = []
    block = None
    for line in output.splitlines() + ["BSS END"]:
        match = re.match(r"^BSS ([0-9a-fA-F:]{17})", line)
        if match or line == "BSS END":
            if block:
                networks.append((block['ssid'] or '<Hidden SSID>', block['bssid'],
                                 frequency_channel(block['freq']),
                                 signal_percent(block['signal']), block['security']))
            block = dict(bssid=match.group(1), ssid='', freq='', signal='', security='OPEN') if match else None
            continue
        if block is None:
            continue
        text = line.strip()
        if text.startswith('SSID: '):
            block['ssid'] = text[6:]
        elif text.startswith('freq: '):
            block['freq'] = text[6:]
        elif text.startswith('signal: '):
            block['signal'] = text[8:].split()[0]
        elif text.startswith('RSN:'):
            block['security'] = 'WPA2'
        elif text.startswith('WPA:') and block['security'] == 'OPEN':
            block['security'] = 'WPA'
        elif 'Authentication suites:' in text and 'SAE' in text:
            block['security'] = 'WPA3' if block['security'] == 'OPEN' else 'WPA2/WPA3'
        elif text.startswith('capability:') and 'Privacy' in text and block['security'] == 'OPEN':
            block['security'] = 'WEP'
    return networks


def get_network_context():
    """Retrieves active subnet, default gateway IP/MAC, and DNS servers."""
    subnet = "192.168.1.0/24"
    gateway_ip = "Unknown"
    gateway_mac = "Unknown"
    dns_servers = []

    try:
        route_out = subprocess.check_output(["ip", "route"], text=True)
        for line in route_out.splitlines():
            if line.startswith("default via"):
                parts = line.split()
                gateway_ip = parts[2]
            elif "src" in line and "/" in line:
                subnet = line.split()[0]

        if gateway_ip != "Unknown":
            neigh_out = subprocess.check_output(["ip", "neigh", "show", gateway_ip], text=True)
            mac_match = re.search(r"lladdr ([0-9a-fA-F:]{17})", neigh_out)
            if mac_match:
                gateway_mac = mac_match.group(1)

        if os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        dns_servers.append(line.split()[1])
    except Exception:
        pass

    return {
        "subnet": subnet,
        "gateway_ip": gateway_ip,
        "gateway_mac": gateway_mac,
        "dns": ", ".join(dns_servers) if dns_servers else "None detected",
    }


def run_nmap_scan(subnet):
    """Runs fast Nmap service version scan on active hosts."""
    try:
        cmd = ["nmap", "-sV", "--version-light", "-F", "-T4", subnet]
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except Exception as e:
        return f"Nmap error: {e} (Ensure nmap is installed)"


def heuristic_analysis(wifi_list, nmap_text, net_ctx):
    """Offline rule-based fallback with Evil-Twin, encryption, and LAN checks."""
    warnings = []

    # 1. Track SSIDs to detect Evil-Twin / Rogue AP anomalies
    ssid_map = defaultdict(list)
    for ssid, bssid, chan, sig, sec in wifi_list:
        if ssid != "<Hidden SSID>":
            ssid_map[ssid].append((bssid, sec))
        if "OPEN" in sec.upper() or sec == "--":
            warnings.append(f"• [OPEN TRAP] '{ssid}' ({bssid}) is unencrypted.")
        elif "WEP" in sec.upper():
            warnings.append(f"• [WEAK CRYPTO] '{ssid}' uses legacy WEP.")

    for ssid, entries in ssid_map.items():
        if len(entries) > 1:
            sec_types = {sec for _, sec in entries}
            if len(sec_types) > 1:
                warnings.append(
                    f"• [EVIL TWIN ALERT] '{ssid}' broadcast across {len(entries)} BSSIDs "
                    f"with mismatched security ({', '.join(sec_types)})!"
                )

    # 2. Check exposed high-risk services in Nmap output
    risky_ports = {
        "21/tcp open": "FTP (cleartext credentials)",
        "23/tcp open": "Telnet (cleartext management)",
        "445/tcp open": "SMB (lateral movement / share exposure)",
        "3389/tcp open": "RDP exposed on local subnet",
    }
    for sig, desc in risky_ports.items():
        if sig in nmap_text:
            warnings.append(f"• [LAN EXPOSURE] {desc} detected.")

    # 3. Gateway check
    if net_ctx["gateway_ip"] != "Unknown" and net_ctx["gateway_mac"] == "Unknown":
        warnings.append("• [ARP NOTICE] Default gateway MAC unresolved in neighbor cache.")

    if not warnings:
        return "[OFFLINE HEURISTIC] No Evil-Twin anomalies, open Wi-Fi traps, or high-risk LAN services flagged."
    return "[OFFLINE HEURISTIC ALERTS]\n" + "\n".join(warnings)


def query_ollama(wifi_list, nmap_text, net_ctx):
    """Sends recon data and network context to local Ollama instance."""
    wifi_summary = "\n".join(
        [f"{s} | {b} | Ch:{c} | {sig} | {sec}" for s, b, c, sig, sec in wifi_list]
    ) or "No Wi-Fi networks found."

    prompt = (
        "You are SpecterNet AI, a network security auditor. Review the Wi-Fi spectrum, "
        "gateway/DNS context, and Nmap service discovery below. Provide a concise 4-bullet "
        "security assessment highlighting any rogue APs, encryption flaws, or exposed services:\n\n"
        f"CONTEXT: Subnet={net_ctx['subnet']} | GW={net_ctx['gateway_ip']} ({net_ctx['gateway_mac']}) | DNS={net_ctx['dns']}\n\n"
        f"WIFI:\n{wifi_summary}\n\n"
        f"NMAP:\n{nmap_text[:1800]}"
    )
    try:
        res = requests.post(
            OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=15,
        )
        return "[OLLAMA AI ANALYST]\n" + res.json().get("response", "").strip()
    except Exception:
        return heuristic_analysis(wifi_list, nmap_text, net_ctx)


class SpecterNetApp(App):
    CSS = """
    Screen { layout: vertical; }
    #net-bar { height: 3; background: $boost; padding: 0 1; content-align: left middle; }
    #top-panels { height: 50%; }
    #wifi-box, #nmap-box { width: 50%; border: solid green; padding: 1; overflow-y: scroll; }
    #ai-box { height: 32%; border: solid cyan; padding: 1; overflow-y: scroll; }
    #controls { height: 15%; border: solid yellow; padding: 1; align: left middle; }
    Button { margin-right: 1; }
    Input { width: 26; margin-right: 1; }
    """

    selected_ssid = None
    latest_report = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("Initializing network context...", id="net-bar")
        with Horizontal(id="top-panels"):
            with Vertical(id="wifi-box"):
                yield Label("📡 Wi-Fi Spectrum & Rogue AP Audit")
                yield DataTable(id="wifi-table")
            with Vertical(id="nmap-box"):
                yield Label("🌐 Live Nmap Service Discovery")
                yield Static("Click 'Run Recon' to scan LAN...", id="nmap-output")
        with Vertical(id="ai-box"):
            yield Label("🧠 Hybrid AI Threat Analyst")
            yield Static("Waiting for scan data...", id="ai-output")
        with Horizontal(id="controls"):
            yield Button("🔍 Run Recon", id="btn-scan", variant="primary")
            yield Button("🎭 Randomize MAC", id="btn-mac", variant="warning")
            yield Input(placeholder="Wi-Fi Password", password=True, id="wifi-pass")
            yield Button("🔗 Connect", id="btn-connect", variant="success")
            yield Button("💾 Export MD", id="btn-export")
            yield Static("", id="status-msg")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#wifi-table", DataTable)
        table.cursor_type = "row"
        table.add_columns("SSID", "BSSID", "Ch", "Signal", "Security")
        self.run_recon()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        table = self.query_one("#wifi-table", DataTable)
        row = table.get_row(event.row_key)
        self.selected_ssid = row[0]
        self.query_one("#status-msg", Static).update(f"Selected: {self.selected_ssid}")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-scan":
            self.run_recon()
        elif event.button.id == "btn-connect":
            self.connect_wifi()
        elif event.button.id == "btn-mac":
            self.randomize_mac()
        elif event.button.id == "btn-export":
            self.export_report()

    @work(exclusive=True, thread=True)
    def run_recon(self) -> None:
        self.call_from_thread(self.query_one("#status-msg", Static).update, "Auditing interfaces & spectrum...")

        # 1. Gateway & DNS Context
        net_ctx = get_network_context()
        ctx_banner = (
            f"Subnet: {net_ctx['subnet']}  |  Gateway: {net_ctx['gateway_ip']} "
            f"[{net_ctx['gateway_mac']}]  |  DNS: {net_ctx['dns']}"
        )
        self.call_from_thread(self.query_one("#net-bar", Static).update, ctx_banner)

        # 2. Wi-Fi Spectrum Audit
        networks, backend, wifi_error = get_wifi_networks()
        table = self.query_one("#wifi-table", DataTable)

        def update_table():
            table.clear()
            if not networks:
                table.add_row("No scan results", "-", "-", "-", "-")
            else:
                for net in networks:
                    table.add_row(*net)

        self.call_from_thread(update_table)
        self.call_from_thread(self.query_one("#status-msg", Static).update,
                              f"Wi-Fi: {backend}" if networks else f"Wi-Fi unavailable: {wifi_error[:150]}")

        # 3. Nmap Service Version Discovery
        self.call_from_thread(
            self.query_one("#nmap-output", Static).update,
            f"Running service discovery on {net_ctx['subnet']}..."
        )
        nmap_res = run_nmap_scan(net_ctx["subnet"])
        self.call_from_thread(self.query_one("#nmap-output", Static).update, nmap_res)

        # 4. Hybrid AI Analysis
        self.call_from_thread(self.query_one("#ai-output", Static).update, "Evaluating security posture...")
        ai_res = query_ollama(networks, nmap_res, net_ctx)
        self.call_from_thread(self.query_one("#ai-output", Static).update, ai_res)
        self.latest_report = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "context": net_ctx,
            "wifi": networks,
            "wifi_backend": backend,
            "wifi_error": wifi_error,
            "nmap": nmap_res,
            "analysis": ai_res,
        }
        self.call_from_thread(self.query_one("#status-msg", Static).update,
                              f"Recon complete. Wi-Fi: {backend}" if networks
                              else f"Recon complete. Wi-Fi: {wifi_error[:140]}")

    def randomize_mac(self) -> None:
        """Avoid changing an active interface and breaking remote access."""
        self.query_one("#status-msg", Static).update(
            "MAC change disabled for safety: disconnects active Wi-Fi; use local console.")

    @work(thread=True)
    def connect_wifi(self) -> None:
        """Only NetworkManager supports connection in this version."""
        if not self.selected_ssid or self.selected_ssid == "No scan results":
            self.call_from_thread(self.query_one("#status-msg", Static).update,
                                  "Select an SSID row first!")
            return
        if not shutil.which("nmcli"):
            self.call_from_thread(self.query_one("#status-msg", Static).update,
                                  "Connect requires NetworkManager; use OS Wi-Fi tools instead.")
            return
        state = run_command(["nmcli", "-t", "-f", "RUNNING", "general"], 5)
        if state.returncode != 0 or state.stdout.strip().lower() != "running":
            self.call_from_thread(self.query_one("#status-msg", Static).update,
                                  "Connect unavailable: NetworkManager not running.")
            return
        password = self.query_one("#wifi-pass", Input).value
        self.call_from_thread(self.query_one("#status-msg", Static).update,
                              f"Connecting to {self.selected_ssid}...")
        cmd = ["nmcli", "dev", "wifi", "connect", self.selected_ssid]
        if password:
            cmd += ["password", password]
        try:
            res = run_command(cmd, 30)
            if res.returncode == 0:
                self.call_from_thread(self.query_one("#status-msg", Static).update,
                                      f"Connected to {self.selected_ssid}!")
                self.run_recon()
            else:
                err = res.stderr.strip() or res.stdout.strip()
                self.call_from_thread(self.query_one("#status-msg", Static).update,
                                      f"Connection failed: {err[:100]}")
        except RuntimeError as exc:
            self.call_from_thread(self.query_one("#status-msg", Static).update,
                                  f"Connection error: {exc}")

    def export_report(self) -> None:
        if not self.latest_report:
            self.query_one("#status-msg", Static).update("Run a scan before exporting.")
            return
        filename = os.path.expanduser(
            f"~/specternet_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        ctx = self.latest_report["context"]
        wifi_lines = "\n".join(
            [f"- {s} ({b}) | Ch {c} | {sig} | {sec}" for s, b, c, sig, sec in self.latest_report["wifi"]]
        ) or "- None detected"
        md_content = (
            f"# SpecterNet Audit Report ({self.latest_report['timestamp']})\n\n"
            f"## Network Context\n"
            f"- Subnet: {ctx['subnet']}\n"
            f"- Gateway: {ctx['gateway_ip']} ({ctx['gateway_mac']})\n"
            f"- DNS Resolvers: {ctx['dns']}\n\n"
            f"## AI / Heuristic Threat Analysis\n"
            f"{self.latest_report['analysis']}\n\n"
            f"## Wi-Fi Spectrum ({self.latest_report['wifi_backend']})\n{wifi_lines}\n\n"
            f"## Nmap Service Discovery\ntext\n{self.latest_report['nmap']}\n\n"
        )
        with open(filename, "w") as f:
            f.write(md_content)
        self.query_one("#status-msg", Static).update(f"Saved: {os.path.basename(filename)}")


if __name__ == "__main__":
    app = SpecterNetApp()
    app.run()
