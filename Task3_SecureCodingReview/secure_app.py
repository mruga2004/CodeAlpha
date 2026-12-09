import os
import re
import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET_KEY") or os.urandom(32).hex()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app_secure.db")
DOCS_DIR = os.path.realpath(os.path.join(BASE_DIR, "docs"))

HOST_RE = re.compile(r"[a-zA-Z0-9.-]{1,253}$")
FILENAME_RE = re.compile(r"[a-zA-Z0-9._-]{1,100}$")


def init_db():
    os.makedirs(DOCS_DIR, exist_ok=True)
    sample_file = os.path.join(DOCS_DIR, "readme.txt")
    if not os.path.exists(sample_file):
        with open(sample_file, "w", encoding="utf-8") as f:
            f.write("Public sample document.\n")
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT OR IGNORE INTO users VALUES (1, 'alice', 'admin'), (2, 'bob', 'user')")
    conn.commit()
    conn.close()


@app.route("/user")
def lookup_user():
    username = request.args.get("username", "").strip()
    if not username or len(username) > 50:
        return {"error": "Invalid username"}, 400
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT id, username, role FROM users WHERE username = ?", (username,)).fetchall()
    conn.close()
    return {"users": rows}


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1").strip()
    if not HOST_RE.match(host):
        return {"error": "Invalid hostname or IP format"}, 400
    proc = subprocess.run(["ping", "-n", "1", host], capture_output=True, text=True, timeout=5, check=False)
    return {"returncode": proc.returncode, "output": proc.stdout}


@app.route("/doc")
def read_doc():
    filename = request.args.get("name", "readme.txt")
    if not FILENAME_RE.match(filename):
        return {"error": "Invalid filename"}, 400
    candidate = os.path.realpath(os.path.join(DOCS_DIR, filename))
    if os.path.commonpath([DOCS_DIR, candidate]) != DOCS_DIR:
        return {"error": "Access denied"}, 403
    if not os.path.isfile(candidate):
        return {"error": "File not found"}, 404
    with open(candidate, "r", encoding="utf-8") as f:
        return {"content": f.read()}


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000)
