"""SYNTHETIC TEST FIXTURE - Flask app with injection flaws."""
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/debug")
def debug():
    return str(eval(request.args["expr"]))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
