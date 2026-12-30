#!/usr/bin/env python3
"""Optional host supervisor. Configuration and credentials stay outside the web API."""
import fcntl
import hashlib
import json
import os
import re
import smtplib
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from email.message import EmailMessage
from pathlib import Path

ROOT = Path("/opt/kontur-dns/private")
ARCHIVE = re.compile(r"kontur-[0-9]{8}T[0-9]{12}Z\.encrypted\.json")


def bridge(container, action, **kwargs):
    result = subprocess.run(["docker", "exec", "-i", container, "python", "-m", "dns_security_api.operations"],
                            input=json.dumps({"action": action, **kwargs}).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=45, check=True)
    return result.stdout if action == "archive" else json.loads(result.stdout)


def offsite(remote, path):
    if not re.fullmatch(r"[A-Za-z0-9_-]+:[^\r\n]*", remote):
        raise ValueError("expected rclone remote:path")
    dest = remote.rstrip("/") + "/" + path.name
    args = ["rclone", "--config", str(ROOT / "rclone.conf"), "--retries", "2"]
    subprocess.run([*args, "copyto", str(path), dest, "--immutable"], check=True, timeout=300,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        copy = Path(temp) / path.name
        subprocess.run([*args, "copyto", dest, str(copy)], check=True, timeout=300,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if copy.read_bytes() != path.read_bytes():
            raise ValueError("remote verification failed")


def mirror(container, remotes, archives, state):
    if not archives or not isinstance(remotes, list):
        raise ValueError("no scheduled archives or invalid destinations")
    completed = set(state.get("sent", []))
    for name in archives:
        if not ARCHIVE.fullmatch(name):
            raise ValueError("invalid archive")
    wanted = {(remote, name): hashlib.sha256((remote + "\n" + name).encode()).hexdigest()
              for remote in remotes for name in archives}
    completed &= set(wanted.values())
    for (remote, name), key in wanted.items():
        if key in completed:
            continue
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            path = Path(temp) / name
            path.write_bytes(bridge(container, "archive", name=name))
            offsite(remote, path)
            completed.add(key)
            state["sent"] = sorted(completed)


def telegram(config, text):
    if not re.fullmatch(r"[0-9]+:[a-zA-Z0-9_-]+", config["token"]):
        raise ValueError("invalid token")
    url = "https://api.telegram.org/bot" + config["token"] + "/sendMessage"
    req = urllib.request.Request(url, data=json.dumps({"chat_id": config["chat"], "text": text}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as response:
        if json.load(response).get("ok") is not True:
            raise ValueError("delivery failed")


def email(config, text):
    msg = EmailMessage()
    msg["From"], msg["To"] = config["from"], config["to"]
    msg["Subject"] = "Контур DNS · Состояние узла"
    msg.set_content(text)
    with smtplib.SMTP_SSL(config["host"], config.get("port", 465), timeout=15,
                          context=ssl.create_default_context()) as client:
        if config.get("user"):
            client.login(config["user"], config["password"])
        if client.send_message(msg):
            raise ValueError("recipient rejected")


def authorize(policy, candidate):
    # The external arbiter must durably isolate the old node and grant exclusive ownership.
    for field in ("master", "id", "ca"):
        if not policy.get(field) or policy[field] != candidate[field]:
            raise ValueError("unexpected cluster")
    proof = {**candidate, "nonce": os.urandom(24).hex()}
    result = subprocess.run([str(ROOT / "fence-master")], input=json.dumps(proof).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True)
    if json.loads(result.stdout) != {"fenced": proof}:
        raise ValueError("fencing not confirmed")


def notify(config, state, problems, checks):
    for key, send in (("telegram", telegram), ("email", email)):
        if not config.get(key):
            continue
        if state.get(key, {}) == problems:
            continue
        lines = sorted(problems.values()) or ["Проблемы устранены"]
        text = (config["container"] + "\n" + "\n".join(lines))[:3500]
        try:
            send(config[key], text)
            state[key] = problems.copy()
            checks[key] = True
        except Exception:
            checks[key] = False


def cycle(config, state):
    container = config["container"]
    checks = {}
    try:
        report = bridge(container, "report")
    except Exception:
        notify(config, state, {"api": "Сервис управления недоступен"}, checks)
        raise
    problems = report["problems"]
    candidate = report["candidate"]
    if config.get("failover") and candidate:
        try:
            authorize(config["failover"], candidate)
            bridge(container, "fenced", candidate=candidate)
            checks["fence"] = True
            problems["promotion"] = "Изоляция подтверждена, запрошена смена роли"
        except Exception:
            checks["fence"] = False
            problems["fence"] = "Смена роли остановлена. Проверьте арбитр и состояние реплики"
    if config.get("remotes") and report["role"] != "replica":
        try:
            mirror(container, config["remotes"], report["archives"], state)
            checks["offsite"] = True
        except Exception:
            checks["offsite"] = False
            problems["offsite"] = "Нет подтверждения внешней копии"
    notify(config, state, problems, checks)
    bridge(container, "status", checks=checks)
    return all(checks.values())


def main():
    os.umask(0o077)
    with (ROOT / "operations.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = ROOT / "operations-state.json"
        state = json.loads(path.read_bytes()) if path.exists() else {}
        config = json.loads((ROOT / "operations.json").read_bytes())
        try:
            return cycle(config, state)
        finally:
            with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as temp:
                temp.write(json.dumps(state).encode())
            os.replace(temp.name, path)


if __name__ == "__main__":
    try:
        sys.exit(0 if main() else 1)
    except Exception as error:
        sys.exit("Operations failed: " + type(error).__name__)
