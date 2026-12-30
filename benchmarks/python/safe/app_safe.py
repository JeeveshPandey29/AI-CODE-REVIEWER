import os
import sqlite3
import subprocess
import ast
import yaml
import hashlib
from pathlib import Path
from werkzeug.utils import secure_filename

ALLOWED_DIR = Path("/var/app/reports").resolve()
API_TOKEN = os.environ.get("API_TOKEN", "")


def get_user_safe(conn: sqlite3.Connection, user_id: int):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


def ping_safe(host: str):
    return subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True, check=False)


def parse_literal_safe(raw: str):
    return ast.literal_eval(raw)


def load_yaml_safe(raw: str):
    return yaml.safe_load(raw)


def read_report_safe(filename: str) -> str:
    clean = secure_filename(filename)
    target = (ALLOWED_DIR / clean).resolve()
    target.relative_to(ALLOWED_DIR)
    return target.read_text(encoding="utf-8")


def hash_password_safe(pw: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000)
