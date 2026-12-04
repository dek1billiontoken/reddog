from flask import Flask, request

app = Flask(__name__)


@app.route("/calc", methods=["POST"])
def calc():
    expr = request.form["expr"]
    return {"result": eval(expr)}
