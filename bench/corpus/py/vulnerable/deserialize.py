import base64
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/session", methods=["POST"])
def session():
    blob = request.form["state"]
    state = pickle.loads(base64.b64decode(blob))
    return {"user": state["user"]}
