#!/usr/bin/env python3
"""Exercise the real web image TLS bridge with temporary self-signed certificates."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

ROOT = Path(__file__).resolve().parent


def command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{args[0]} {args[1]} failed: {error.output.strip()}") from error


def make_pair(directory, label):
    cert, key = directory / f"{label}.crt", directory / f"{label}.key"
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
            "-subj", f"/CN={label}.example", "-keyout", str(key), "-out", str(cert))
    return cert, key


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.read_text())).hexdigest()


def served(web):
    script = ("import hashlib,socket,ssl; c=ssl._create_unverified_context(); "
              "s=c.wrap_socket(socket.create_connection(('127.0.0.1',443),timeout=2),server_hostname='localhost'); "
              "print(hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()); s.close()")
    return command("docker", "exec", web, "python3", "-c", script)


def status_of(web):
    return json.loads(command("docker", "exec", web, "cat", "/var/lib/dns-tls-status/status.json"))


def wait(predicate, description, timeout=25):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError):
            pass
        sleep(.2)
    raise AssertionError("Timed out: " + description)


def main():
    token = uuid4().hex[:10]
    network = "dns-tls-smoke-" + token
    api = network + "-api"
    web = network + "-web"
    with TemporaryDirectory(prefix="dns-tls-smoke-") as temporary:
        root = Path(temporary)
        config, status = root / "config", root / "status"
        config.mkdir(); status.mkdir()
        cert1, key1 = make_pair(root, "bootstrap")
        cert2, key2 = make_pair(root, "replacement")
        operator = root / "operator.conf"
        operator.write_text("# isolated TLS smoke\n")
        try:
            command("docker", "network", "create", "--internal", network)
            command("docker", "run", "-d", "--name", api, "--network", network, "--network-alias", "api",
                    "--entrypoint", "python3", "deploy-api", "-m", "http.server", "8080")
            command("docker", "run", "-d", "--name", web, "--network", network,
                    "-e", "DNS_SECURITY_TLS_ENABLED=1", "-v", f"{ROOT / 'nginx-lan.conf'}:/etc/nginx/conf.d/lan.conf:ro",
                    "-v", f"{cert1}:/etc/nginx/lan.crt:ro", "-v", f"{key1}:/etc/nginx/lan.key:ro",
                    "-v", f"{operator}:/etc/nginx/lan-operator.conf:ro",
                    "-v", f"{config}:/var/lib/dns-tls:ro", "-v", f"{status}:/var/lib/dns-tls-status",
                    "--tmpfs", "/run/dns-tls:rw,mode=0700", "deploy-web")
            original = fingerprint(cert1)
            wait(lambda: served(web) == original, "bootstrap certificate")
            print("PASS bootstrap HTTPS serves expected certificate", flush=True)

            revision = uuid4().hex
            directory = config / "versions" / revision
            directory.mkdir(parents=True)
            (directory / "certificate.pem").write_bytes(cert2.read_bytes())
            (directory / "private.key").write_bytes(key2.read_bytes())
            request_id = uuid4().hex
            (config / "desired.json").write_text(json.dumps({"revision": revision, "request_id": request_id}))
            desired = fingerprint(cert2)
            wait(lambda: status_of(web).get("active_revision") == revision
                 and served(web) == desired, "new certificate activation")
            print("PASS new certificate activated and served over real TLS", flush=True)

            bad_revision = uuid4().hex
            bad = config / "versions" / bad_revision
            bad.mkdir()
            (bad / "certificate.pem").write_bytes(cert1.read_bytes())
            (bad / "private.key").write_bytes(key2.read_bytes())
            bad_id = uuid4().hex
            (config / "desired.json").write_text(json.dumps({"revision": bad_revision, "request_id": bad_id}))
            wait(lambda: (lambda row: row.get("request_id") == bad_id and row.get("state") == "error"
                 and row.get("rollback_verified") is True)(status_of(web)),
                 "failed activation rollback")
            assert served(web) == desired
            print("PASS mismatched key rejected and previous HTTPS certificate retained", flush=True)
        except Exception:
            try:
                print("TLS STATUS:", status_of(web), flush=True)
                print(command("docker", "inspect", "--format", "{{json .State}} {{json .NetworkSettings.Ports}}", web), flush=True)
                print(command("docker", "logs", "--tail", "120", web), flush=True)
            except Exception:
                pass
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", web, api], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["docker", "network", "rm", network], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
