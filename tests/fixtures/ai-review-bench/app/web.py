import os
import sqlite3
import subprocess
import yaml
from flask import request

DB = sqlite3.connect("app.db")


def run_tool():
    # TP: user input reaches a shell
    cmd = request.args.get("cmd")
    return subprocess.call(cmd, shell=True)


def search():
    # TP: SQL built from user input
    name = request.args.get("name")
    return DB.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def load_settings():
    # TP: untrusted YAML upload parsed with the unsafe loader
    return yaml.load(request.files["cfg"].read(), Loader=yaml.Loader)


def calc():
    # TP: eval of request data
    return str(eval(request.form["expr"]))


def table_count(table_key):
    # FP: table name comes from a fixed allowlist, value is parameterized
    tables = {"u": "users", "o": "orders"}
    table = tables[table_key]
    return DB.execute(f"SELECT COUNT(*) FROM {table} WHERE active = ?", (1,)).fetchone()
