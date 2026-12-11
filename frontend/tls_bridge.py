"""Nginx TLS volume bridge. Runs only inside the web container."""
from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
from tempfile import NamedTemporaryFile
from threading import Event, Thread
from time import monotonic

CONFIG = Path(os.getenv("DNS_SECURITY_TLS_CONFIG_DIR", "/var/lib/dns-tls"))
STATUS = Path(os.getenv("DNS_SECURITY_TLS_STATUS_DIR", "/var/lib/dns-tls-status"))
RUNTIME = Path(os.getenv("DNS_SECURITY_TLS_RUNTIME_DIR", "/run/dns-tls"))
LEGACY_CERT = Path(os.getenv("DNS_SECURITY_TLS_LEGACY_CERT", "/etc/nginx/lan.crt"))
LEGACY_KEY = Path(os.getenv("DNS_SECURITY_TLS_LEGACY_KEY", "/etc/nginx/lan.key"))
PROBE_PORT = int(os.getenv("DNS_SECURITY_TLS_PROBE_PORT", "443"))
REVISION = re.compile(r"[a-f0-9]{32}\Z")
CERTIFICATE = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")
STOP = Event()


class BridgeError(Exception):
    pass


def read(path, default=None):
    try:
        if path.stat().st_size > 128 * 1024:
            raise BridgeError("tls_bridge_invalid_file")
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def write(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        temporary = Path(staged.name)
        try:
            staged.write(data)
            staged.flush()
            os.fsync(staged.fileno())
            staged.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def fingerprint(pem):
    match = CERTIFICATE.search(pem)
    if match is None:
        raise BridgeError("tls_invalid_certificate")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(match.group().decode("ascii"))).hexdigest()


def command(args, code):
    try:
        result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        raise BridgeError(code) from None
    if result.returncode:
        raise BridgeError(code)


def source(revision):
    if revision == "bootstrap":
        return LEGACY_CERT, LEGACY_KEY
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise BridgeError("tls_invalid_revision")
    directory = CONFIG / "versions" / revision
    if directory.is_symlink():
        raise BridgeError("tls_invalid_revision")
    paths = directory / "certificate.pem", directory / "private.key"
    if any(path.is_symlink() for path in paths):
        raise BridgeError("tls_invalid_revision")
    return paths


def stage(revision, *, allow_expired=False):
    cert, key = source(revision)
    try:
        if cert.stat().st_size > 65536 or key.stat().st_size > 32768:
            raise BridgeError("tls_bundle_too_large")
        pem, private = cert.read_bytes(), key.read_bytes()
    except OSError:
        raise BridgeError("tls_bundle_unavailable") from None
    directory = RUNTIME / "versions" / revision
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    write(directory / "certificate.pem", pem)
    write(directory / "private.key", private)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "certificate.pem", directory / "private.key")
    except (OSError, ssl.SSLError):
        raise BridgeError("tls_invalid_pair") from None
    if not allow_expired:
        command(["openssl", "x509", "-in", str(directory / "certificate.pem"), "-noout", "-checkend", "0"], "tls_certificate_expired")
    return {"revision": revision, "certificate_pem": pem.decode("ascii"), "sha256": fingerprint(pem)}


def switch(revision):
    temporary = RUNTIME / "current.next"
    temporary.unlink(missing_ok=True)
    temporary.symlink_to("versions/" + revision, target_is_directory=True)
    temporary.replace(RUNTIME / "current")


def probe(expected, timeout=5):
    deadline = monotonic() + timeout
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Local activation probe compares the exact validated leaf fingerprint.
    # Trust-store verification here would reject the supported self-signed bootstrap.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    while monotonic() < deadline and not STOP.is_set():
        try:
            with socket.create_connection(("127.0.0.1", PROBE_PORT), timeout=.5) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as secured:
                    if hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest() == expected:
                        return True
        except (OSError, ssl.SSLError):
            pass
        STOP.wait(.2)
    return False


def publish(active, request_id=None, *, error=None, rollback_verified=False, state=None):
    value = {"state": state or ("error" if error else "active"), "request_id": request_id,
             "active_revision": active["revision"], "certificate_pem": active["certificate_pem"],
             "sha256": active["sha256"], "error": error, "rollback_verified": rollback_verified,
             "updated_at": datetime.now(UTC).isoformat()}
    write(STATUS / "status.json", json.dumps(value, separators=(",", ":")).encode())


def initialize():
    RUNTIME.mkdir(parents=True, mode=0o700, exist_ok=True)
    STATUS.mkdir(parents=True, mode=0o700, exist_ok=True)
    previous = read(STATUS / "status.json", {})
    revision = previous.get("active_revision", "bootstrap")
    try:
        active = stage(revision, allow_expired=True)
    except BridgeError:
        active = stage("bootstrap", allow_expired=True)
    switch(active["revision"])
    write(RUNTIME / "active.json", json.dumps(active).encode())
    publish(active, state="starting")


def apply(desired, active):
    request_id, revision = desired.get("request_id"), desired.get("revision")
    if not isinstance(request_id, str) or not REVISION.fullmatch(request_id):
        raise BridgeError("tls_invalid_request")
    if revision == active["revision"]:
        if probe(active["sha256"]):
            publish(active, request_id)
        else:
            publish(active, request_id, error="tls_probe_failed")
        return active
    switched = False
    try:
        candidate = stage(revision)
        switch(revision)
        switched = True
        command(["nginx", "-t"], "tls_nginx_test_failed")
        command(["nginx", "-s", "reload"], "tls_reload_failed")
        if not probe(candidate["sha256"]):
            raise BridgeError("tls_probe_failed")
    except BridgeError as failure:
        switch(active["revision"])
        if switched:
            try:
                command(["nginx", "-t"], "tls_rollback_test_failed")
                command(["nginx", "-s", "reload"], "tls_rollback_reload_failed")
            except BridgeError:
                pass
        publish(active, request_id, error=str(failure), rollback_verified=probe(active["sha256"]))
        return active
    write(RUNTIME / "active.json", json.dumps(candidate).encode())
    publish(candidate, request_id)
    return candidate


def watch():
    active = read(RUNTIME / "active.json")
    last_request, heartbeat = None, 0
    if not probe(active["sha256"], timeout=10):
        publish(active, error="tls_probe_failed")
    while not STOP.is_set():
        try:
            desired = read(CONFIG / "desired.json", {})
            request_id = desired.get("request_id")
            if request_id and request_id != last_request:
                active = apply(desired, active)
                last_request = request_id
                heartbeat = monotonic()
            elif monotonic() - heartbeat >= 5:
                status = read(STATUS / "status.json", {})
                publish(active, last_request, error=status.get("error"),
                        rollback_verified=status.get("rollback_verified", False))
                heartbeat = monotonic()
        except (OSError, ValueError, BridgeError):
            try:
                publish(active, last_request, error="tls_bridge_io_failed")
            except OSError:
                pass
        STOP.wait(.25)


def supervise(arguments):
    process = subprocess.Popen(["/docker-entrypoint.sh", *arguments])
    def terminate(signum, frame):
        STOP.set()
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    # The stock entrypoint runs the initialization hook before starting Nginx.
    deadline = monotonic() + 20
    while not (RUNTIME / "active.json").exists() and process.poll() is None and monotonic() < deadline:
        STOP.wait(.1)
    if (RUNTIME / "active.json").exists():
        Thread(target=watch, name="tls-bridge", daemon=True).start()
    try:
        while process.poll() is None and not STOP.wait(.2):
            pass
        if process.poll() is None:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        return process.wait()
    finally:
        STOP.set()


if __name__ == "__main__":
    if sys.argv[1:] == ["--initialize"]:
        initialize()
    else:
        sys.exit(supervise(sys.argv[1:]))
