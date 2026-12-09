
import os
import sqlite3
import subprocess
from flask import Flask, request

app = Flask(__name__)

# CWE-798: Hardcoded secret key
app.config["SECRET_KEY"] = "super-secret-dev-key-123"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app_vuln.db")
DOCS_DIR = os.path.join(BASE_DIR, "docs")


def init_db():
    os.makedirs(DOCS_DIR, exist_ok=True)
    with open(os.path.join(DOCS_DIR, "readme.txt"), "w", encoding="utf-8") as f:
        f.write("Public sample document.\n")

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users VALUES (1, 'alice', 'admin'), (2, 'bob', 'user')"
    )
    conn.commit()
    conn.close()


@app.route("/user")
def lookup_user():
    username = request.args.get("username", "")
    conn = sqlite3.connect(DB_PATH)
    # CWE-89: SQL Injection via string interpolation
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    rows = conn.execute(query).fetchall()
    conn.close()
    return {"users": rows}


@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    # CWE-78: OS Command Injection via shell=True
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return {"output": output}


@app.route("/doc")
def read_doc():
    filename = request.args.get("name", "readme.txt")
    # CWE-22: Path Traversal
    target_path = os.path.join(DOCS_DIR, filename)
    with open(target_path, "r", encoding="utf-8") as f:
        return {"content": f.read()}


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000)