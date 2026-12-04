import json

from flask import Flask, request

app = Flask(__name__)


@app.route("/session", methods=["POST"])
def session():
    state = json.loads(request.form["state"])
    return {"user": str(state.get("user", ""))}
