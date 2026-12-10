import requests as http_lib
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    reply = http_lib.get(request.args["url"], timeout=5)
    return reply.text
