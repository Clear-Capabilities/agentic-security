import requests as http_lib
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    reply = http_lib.get("https://status.example.com/health", timeout=5, params={"q": request.args["q"]})
    return str(reply.status_code)
