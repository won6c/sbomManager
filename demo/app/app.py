import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.post("/compress")
def compress():
    # helper reads stdin, writes zlib-compressed bytes to stdout
    out = subprocess.run(["/usr/local/bin/zhelper"], input=request.get_data(), capture_output=True, check=True)
    return out.stdout, 200, {"Content-Type": "application/octet-stream"}
