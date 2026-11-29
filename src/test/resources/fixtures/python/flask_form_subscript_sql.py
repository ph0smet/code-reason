import sqlite3
from flask import Flask, request

app = Flask(__name__)

@app.route("/unsafe", methods=["POST"])
def unsafe():
    db = sqlite3.connect(":memory:")
    query = request.form["query"]
    db.execute(query)

@app.route("/safe", methods=["POST"])
def safe():
    db = sqlite3.connect(":memory:")
    value = request.form["value"]
    db.execute("SELECT * FROM users WHERE id = ?", (value,))
