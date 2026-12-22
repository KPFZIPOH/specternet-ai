# specternet-ai
Basic Networking tool in textual base

git pull
cd ~/src/specternetai

sudo apt update
sudo apt install -y python3-venv

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install textual requests

python3 ./specternet-ai.py
