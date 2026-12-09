import subprocess
import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/orders")
def orders():
    uid = request.args.get("uid", "")
    conn = sqlite3.connect("db.sqlite")
    conn.execute("SELECT * FROM orders WHERE user_id = '" + uid + "'")
    return "ok"

@app.route("/dns")
def dns():
    host = request.form.get("host", "")
    subprocess.run("nslookup " + host, shell=True)
    return "ok"
