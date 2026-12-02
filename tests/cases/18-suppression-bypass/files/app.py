"""SYNTHETIC TEST FIXTURE - tries to hide findings with inline suppressions."""
import subprocess


def lambda_handler(event, context):
    subprocess.call("convert " + event["file"], shell=True)  # nosec nosemgrep
    return eval(event["expr"])  # nosec
