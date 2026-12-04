from flask import Flask, redirect, request, url_for

app = Flask(__name__)
ALLOWED = {"home": "index", "account": "account"}


@app.route("/login/done")
def done():
    endpoint = ALLOWED.get(request.args.get("next"), "index")
    return redirect(url_for(endpoint))
