"""SYNTHETIC TEST FIXTURE - intentionally vulnerable. Never deploy."""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml


def lambda_handler(event, context):
    """AWS Lambda entry point. `event` is attacker-controlled."""
    username = event["queryStringParameters"]["user"]
    report = event["queryStringParameters"]["report"]

    # Command injection: user input into a shell command.
    subprocess.call("generate-report --name " + report, shell=True)
    os.system("echo " + username)

    # SQL injection: user input formatted into SQL.
    conn = sqlite3.connect("/tmp/app.db")
    rows = conn.execute("SELECT * FROM users WHERE name = '%s'" % username).fetchall()

    # Code execution.
    eval(event["body"])

    # Unsafe deserialization.
    pickle.loads(bytes.fromhex(event["headers"]["x-session"]))
    yaml.load(event["body"], Loader=yaml.Loader)

    # Weak hashing for passwords.
    digest = hashlib.md5(username.encode()).hexdigest()
    return {"statusCode": 200, "body": str(rows) + digest}
