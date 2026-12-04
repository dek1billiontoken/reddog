from flask import Flask, request
from db import connection

app = Flask(__name__)


@app.route("/users")
def users():
    uid = request.args.get("id")
    cur = connection().cursor()
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    return {"rows": cur.fetchall()}
