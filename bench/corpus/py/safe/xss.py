from markupsafe import escape
from flask import Flask, make_response, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = escape(request.args.get("q", ""))
    return make_response("<h1>Results for " + q + "</h1>")
