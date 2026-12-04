import requests
from flask import Flask, abort, request

app = Flask(__name__)
FEEDS = {"news": "https://feeds.example.com/news.xml"}


@app.route("/preview")
def preview():
    target = FEEDS.get(request.args.get("feed"))
    if target is None:
        abort(404)
    return requests.get(target, timeout=5).text
