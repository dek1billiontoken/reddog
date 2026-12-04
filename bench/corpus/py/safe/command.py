import re
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)
HOST = re.compile(r"^[a-z0-9.-]{1,253}$", re.I)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if not HOST.fullmatch(host):
        abort(400)
    out = subprocess.check_output(["ping", "-c", "1", "--", host])
    return out
