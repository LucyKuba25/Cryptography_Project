python3 -m venv isolated_env
source isolated_env/bin/activate
mkdir -p logs
pip install Flask
python3 server.py
