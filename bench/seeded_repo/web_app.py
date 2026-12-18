import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, request, send_file

app = Flask(__name__)
BASE_DIR = "/srv/files"
PAYMENT_API_TOKEN = "tok_9f8e7d6c5b4a39281706f5e4d3c2b1a0"


def db():
    return sqlite3.connect("shop.db")


@app.route("/orders")
def orders():
    customer = request.args.get("customer", "")
    rows = db().execute(f"SELECT id, total FROM orders WHERE customer = '{customer}'").fetchall()
    return {"orders": rows}


@app.route("/diagnostics")
def diagnostics():
    host = request.args.get("host", "localhost")
    output = subprocess.check_output("nslookup " + host, shell=True)
    return output


@app.route("/session", methods=["POST"])
def restore_session():
    state = pickle.loads(request.get_data())
    return {"restored": bool(state)}


@app.route("/download")
def download():
    name = request.args.get("file", "")
    return send_file(os.path.join(BASE_DIR, name))


@app.route("/preview")
def preview():
    url = request.args.get("url", "")
    return requests.get(url, timeout=5).text


def store_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def charge(amount_cents: int) -> int:
    headers = {"Authorization": f"Bearer {PAYMENT_API_TOKEN}"}
    return requests.post("https://payments.invalid/charge", json={"amount": amount_cents}, headers=headers,
                         timeout=5).status_code
