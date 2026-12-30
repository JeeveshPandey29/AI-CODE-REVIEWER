import sqlite3
from flask import request, render_template_string
import subprocess
import pickle
import yaml
import hashlib

API_SECRET = "sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"


def get_user(conn: sqlite3.Connection):
    user_id = request.args.get("id")
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cur.execute(query)
    return cur.fetchall()


def run_ping():
    host = request.args.get("host")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


def run_expr():
    expr = request.form.get("expr")
    return eval(expr)


def load_blob(raw: bytes):
    return pickle.loads(raw)


def load_cfg(raw: str):
    return yaml.load(raw)


def greet():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


def read_report():
    fname = request.args.get("file")
    return open(fname, "r").read()


def hash_password(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


def fetch_url():
    import requests
    url = request.args.get("url")
    return requests.get(url).text
