# Lab fixture: every lane fires. Never deploy.
import os
import pickle

import requests


def run(request):
    os.system(request.args["c"])
    pickle.loads(request.data)
    return requests.get(request.args["url"],
                        allow_redirects=True)


HEADERS = "Content-Length: 5\nTransfer-Encoding: chunked"
CACHE = {"Cache-Control": "public"}
HOST = request.headers["X-Forwarded-Host"]  # noqa: F821
TOKEN = jwt.decode(t, options={"verify_signature": False})  # noqa
MERGED = merge({}, JSON.parse(req.body))  # noqa

RAW = """POST / HTTP/1.1
Content-Length: 6
Transfer-Encoding: chunked

"""
