"""Shared helpers. Standard library only (no third-party code in the trusted path)."""
import hashlib
import json
import os
import re
import sys

SEVERITY_ORDER = ["UNKNOWN", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid JSON in %s: %s" % (path, exc))


def load_json_any(path):
    """One JSON document, or a stream of concatenated / newline-separated documents
    (returned as a list). Raises ValueError if neither."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    try:
        return json.loads(text)
    except ValueError:
        pass
    dec = json.JSONDecoder()
    idx, docs = 0, []
    while True:
        while idx < len(text) and text[idx] in " \t\r\n":
            idx += 1
        if idx >= len(text):
            break
        try:
            obj, idx = dec.raw_decode(text, idx)
        except ValueError as exc:
            raise ValueError("invalid JSON in %s: %s" % (path, exc))
        docs.append(obj)
    if not docs:
        raise ValueError("no JSON documents in %s" % path)
    return docs


def write_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def md(text, limit=500):
    """Make untrusted text safe to place inside Markdown (tables, inline)."""
    if text is None:
        return ""
    text = str(text)
    text = _CONTROL.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    for ch in ("\\", "`", "|", "<", ">", "[", "]", "*", "_", "#"):
        text = text.replace(ch, "\\" + ch)
    return text


def sev_rank(sev):
    try:
        return SEVERITY_ORDER.index(str(sev).upper())
    except ValueError:
        return 0


def score_to_severity(score):
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def die(msg, code=2):
    sys.stderr.write("ERROR: %s\n" % msg)
    sys.exit(code)
