#!/usr/bin/env python3
"""One pass of the two-node update worker. Run on the master from a systemd timer."""
import argparse
import fcntl
import json
import os
import re
import subprocess
from time import time

UPDATE = "/opt/kontur-dns/private/Update.sh"


def version(tag):
    if not re.fullmatch(r"v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", tag):
        raise ValueError("expected stable vX.Y.Z")
    return tuple(map(int, tag[1:].split(".")))


def invoke(host, action, data=None):
    command = [UPDATE, action]
    if host:
        command = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=10",
                   "-oServerAliveInterval=15", "-oServerAliveCountMax=4", "--", host, "sudo", "-n", *command]
    if action == "--maintenance":
        proc = subprocess.run(command, input=json.dumps(data or {}), text=True, stdout=subprocess.PIPE,
                              timeout=90, check=True)
        return json.loads(proc.stdout)
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL)


def verify_release(tag):
    version(tag)
    url = "https://api.github.com/repos/andrei-s96s/kontur-dns/releases/latest"
    release = json.loads(subprocess.check_output(["curl", "-fsS", "--max-time", "20", url], timeout=25))
    if (release.get("tag_name") != tag or release.get("prerelease") is not False
            or release.get("draft") is not False):
        raise ValueError("release changed, check again")


def process(replica, target=None, run=invoke, verify=verify_release):
    pinned = bool(target)
    candidate = version(target) if pinned else None
    master = run(None, "--maintenance")
    if master["role"] != "master" or len(master["peers"]) != 1:
        raise ValueError("expected master with one replica")
    offer = target if candidate and candidate > version(master["version"]) else None
    state = run(None, "--maintenance", {"offer": offer, "automatic": not target})
    job = state["job"]
    if not job or state["stage"] in ("failed", "done"):
        return

    def progress(stage):
        print(stage, flush=True)
        run(None, "--maintenance", {"id": job["id"], "stage": stage})

    def check_pair():
        primary = run(None, "--maintenance")
        peer = run(replica, "--maintenance")
        if (primary["role"] != "master" or primary["id"] != master["id"] or
                primary["peers"] != master["peers"] or peer["role"] != "replica" or
                peer["id"] != master["peers"][0]):
            raise ValueError("unexpected cluster membership")
        return primary, peer

    # Do not replay a partially applied rollout or an old queued request.
    if (state["stage"] != "queued" or (target and (not offer or job["target"] != offer))
            or not 0 <= time() - job["created"] < 600):
        progress("failed")
        return
    try:
        progress("checking")
        if not target:
            target = job["target"]
            candidate = version(target)
            if candidate <= version(master["version"]):
                raise ValueError("expected newer stable release")
            verify(target)
        primary, peer = check_pair()
        if any(node.get("free", 2**31 if pinned else 0) < 2**31 for node in (primary, peer)):
            raise ValueError("less than 2 GiB free on a node")
        if version(peer["version"]) > candidate or primary["version"] != master["version"]:
            raise ValueError("version changed or downgrade requested")
        run(None, "--check")
        run(replica, "--check")
        progress("replica")
        if peer["version"] != target:
            run(replica, target)
        run(replica, "--check")
        primary, peer = check_pair()
        if peer["version"] != target or primary["version"] != master["version"]:
            raise ValueError("replica not ready or master changed")
        progress("master")
        run(None, target)
        progress("verifying")
        run(None, "--check")
        run(replica, "--check")
        if any(node["version"] != target for node in check_pair()):
            raise ValueError("final version mismatch")
        progress("done")
    except Exception:
        progress("failed")
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--replica", required=True, help="SSH host alias")
    parser.add_argument("--target", default=os.getenv("TARGET"), help="optional pinned stable tag")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,252}", args.replica):
        parser.error("invalid SSH host")
    with open("/run/kontur-dns-rolling.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        process(args.replica, args.target)
