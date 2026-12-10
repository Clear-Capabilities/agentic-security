import os
from bottle import request, route


@route("/script", method="POST")
def script():
    wanted = request.forms.get("name")
    name = "default.sh" if wanted else "empty.sh"
    return open(os.path.join("/srv/scripts", name)).read()
