import os
from bottle import request, route


@route("/script", method="POST")
def script():
    name = request.forms.get("name")
    return open(os.path.join("/srv/scripts", name)).read()
