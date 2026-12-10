from pathlib import Path
import anyio
from flask import Flask, request

app = Flask(__name__)


@app.route("/upload", methods=["POST"])
def upload():
    target = Path("/data/uploads") / request.args["name"]
    target.write_bytes(request.get_data())
    return "ok"


@app.route("/note", methods=["POST"])
def note():
    target = Path("/data/notes") / request.args["name"]
    anyio.Path(target).write_text("saved")
    return "ok"
