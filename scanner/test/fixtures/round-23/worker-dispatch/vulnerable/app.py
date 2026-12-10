import os
import threading
import gevent
from flask import Flask, request

app = Flask(__name__)


def read_report(report_path, mode):
    with open(report_path, mode) as handle:
        return handle.read()


def read_log(log_path):
    with open(log_path) as handle:
        return handle.read()


@app.route("/report", methods=["POST"])
def report():
    chosen = os.path.join("/srv/reports", request.form.get("name"))
    threading.Thread(target=read_report, args=(chosen, "r")).start()
    return "ok"


@app.route("/log", methods=["POST"])
def log():
    chosen = os.path.join("/srv/logs", request.form.get("name"))
    gevent.spawn(read_log, chosen)
    return "ok"
