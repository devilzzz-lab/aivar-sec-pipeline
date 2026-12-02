#!/usr/bin/env python3
"""Install one pinned tool from tools/tools.lock.json.

- Refuses anything not in the lock file.
- Downloads over HTTPS only, verifies SHA-256 before extracting or executing.
- Extracts tar.gz safely (no absolute paths, no '..', no links).
- Adds the install directory to GITHUB_PATH when running in Actions.

Usage: install_tool.py <lockfile> <tool> <install_dir>
"""
import os
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import die, load_json, sha256_file  # noqa: E402


def _validated_members(tar, dest):
    """Yield only regular files and directories that stay inside dest; refuse anything else."""
    dest_real = os.path.realpath(dest)
    for m in tar.getmembers():
        if m.issym() or m.islnk() or m.isdev():
            die("archive contains link/device member: %s" % m.name)
        target = os.path.realpath(os.path.join(dest, m.name))
        if not (target == dest_real or target.startswith(dest_real + os.sep)):
            die("archive path escapes destination: %s" % m.name)
        yield m


def safe_extract(archive, dest):
    """Extract regular files and directories one by one (no tarfile.extractall)."""
    with tarfile.open(archive, "r:gz") as tar:
        for m in _validated_members(tar, dest):
            target = os.path.join(dest, m.name)
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            if not m.isfile():
                continue
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            src = tar.extractfile(m)
            if src is None:
                continue
            with src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, (m.mode & 0o755) | 0o600)


def safe_unzip(archive, dest):
    dest_real = os.path.realpath(dest)
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = os.path.realpath(os.path.join(dest, info.filename))
            if not (target == dest_real or target.startswith(dest_real + os.sep)):
                die("zip path escapes destination: %s" % info.filename)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                die("zip contains a symlink: %s" % info.filename)
        for info in zf.infolist():
            target = os.path.join(dest, info.filename)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def main():
    if len(sys.argv) != 4:
        die("usage: install_tool.py <lockfile> <tool> <install_dir>")
    lockfile, name, install_dir = sys.argv[1:4]
    lock = load_json(lockfile)
    entry = (lock or {}).get("tools", {}).get(name)
    if not entry:
        die("tool %r is not in %s" % (name, lockfile))
    url = entry["url"]
    if not url.startswith("https://"):
        die("non-HTTPS URL refused for %s" % name)
    expected = entry["sha256"].lower()

    os.makedirs(install_dir, exist_ok=True)
    tmp = os.path.join(install_dir, ".dl-" + name)
    req = urllib.request.Request(url, headers={"User-Agent": "aivar-sec-pipeline-installer"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
        shutil.copyfileobj(resp, out)

    actual = sha256_file(tmp)
    if actual != expected:
        os.remove(tmp)
        die("SHA-256 MISMATCH for %s: expected %s got %s" % (name, expected, actual), code=3)
    print("verified sha256 %s for %s %s" % (actual, name, entry["version"]))

    bindir = os.path.join(install_dir, name)
    os.makedirs(bindir, exist_ok=True)
    final = os.path.join(bindir, entry.get("binary") or name)
    if entry["type"] == "binary":
        shutil.move(tmp, final)
    elif entry["type"] == "data-zip":
        # Not an executable: unpack data (for example policy rules) into bindir.
        safe_unzip(tmp, bindir)
        os.remove(tmp)
        print("unpacked data %s -> %s" % (name, bindir))
        return
    elif entry["type"] == "data-tar.gz":
        safe_extract(tmp, bindir)
        os.remove(tmp)
        print("unpacked data %s -> %s" % (name, bindir))
        return
    elif entry["type"] == "zip":
        stage = os.path.join(install_dir, ".stage-" + name)
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(stage)
        safe_unzip(tmp, stage)
        found = None
        for root, _dirs, files in os.walk(stage):
            if entry["binary"] in files:
                found = os.path.join(root, entry["binary"])
                break
        if not found:
            die("binary %s not found in archive" % entry["binary"])
        shutil.move(found, final)
        shutil.rmtree(stage, ignore_errors=True)
        os.remove(tmp)
    elif entry["type"] == "tar.gz":
        stage = os.path.join(install_dir, ".stage-" + name)
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(stage)
        safe_extract(tmp, stage)
        found = None
        for root, _dirs, files in os.walk(stage):
            if entry["binary"] in files:
                found = os.path.join(root, entry["binary"])
                break
        if not found:
            die("binary %s not found in archive" % entry["binary"])
        shutil.move(found, final)
        shutil.rmtree(stage, ignore_errors=True)
        os.remove(tmp)
    else:
        die("unknown type %s" % entry["type"])
    os.chmod(final, os.stat(final).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    gh_path = os.environ.get("GITHUB_PATH")
    if gh_path:
        with open(gh_path, "a", encoding="utf-8") as fh:
            fh.write(bindir + "\n")
    gh_env = os.environ.get("GITHUB_ENV")
    if gh_env:
        var = name.upper().replace("-", "_") + "_VERSION"
        with open(gh_env, "a", encoding="utf-8") as fh:
            fh.write("%s=%s\n" % (var, entry["version"]))
    print("installed %s -> %s" % (name, final))


if __name__ == "__main__":
    main()
