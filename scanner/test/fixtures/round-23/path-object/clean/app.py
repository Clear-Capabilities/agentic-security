from pathlib import Path
from flask import Flask, request

app = Flask(__name__)


@app.route("/upload", methods=["POST"])
def upload():
    target = Path("/data/uploads/latest.bin")
    target.write_bytes(request.get_data())
    Path("/data/notes/latest.txt").write_text(request.args["body"])
    return "ok"
