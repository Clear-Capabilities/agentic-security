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
    wanted = request.form.get("name")
    threading.Thread(target=read_report, args=("/srv/reports/daily.txt", "r")).start()
    gevent.spawn(read_log, "/srv/logs/app.log")
    return "ok" if wanted else "none"
