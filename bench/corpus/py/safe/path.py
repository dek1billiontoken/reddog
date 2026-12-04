import os

from flask import Flask, request

app = Flask(__name__)
UPLOADS = "/srv/uploads"


@app.route("/files")
def files():
    name = os.path.basename(request.args.get("name", ""))
    with open(os.path.join(UPLOADS, name), "rb") as fh:
        return fh.read()
