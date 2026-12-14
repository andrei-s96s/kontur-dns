#!/usr/bin/env python3
"""Provision a node pair, inspect a follower, or push a signed DNS revision.

The sender validates the follower's HTTPS certificate. Never place a key in
command-line arguments, URLs, logs or DNS settings exports.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4

IDENTITY = re.compile(r"[a-z][a-z0-9-]{0,47}\Z")
PATH = "/node-sync/v1"
MAX_BODY = 16 * 1024 * 1024


def private(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def pair(directory, sender, target):
    if not IDENTITY.fullmatch(sender) or not IDENTITY.fullmatch(target) or sender == target:
        raise ValueError("Invalid or duplicate node identifiers")
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    key = secrets.token_bytes(32)
    private(directory / "sender.key", key.hex().encode() + b"\n")
    private(directory / "follower-peers.json", json.dumps({"peers": {sender: key.hex()}}).encode())
    print(json.dumps({"sender_id": sender, "target_id": target,
        "sender_key": str(directory / "sender.key"),
        "follower_peer_file": str(directory / "follower-peers.json")}, ensure_ascii=False))


def key_from(path):
    path = Path(path)
    if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_size > 128:
        raise ValueError("Node key file must be private (0600) and regular")
    data = path.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", data):
        raise ValueError("Invalid 32-byte node key")
    return bytes.fromhex(data)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def signed(key, method, path, sender, target, sequence, body):
    stamp = str(int(datetime.now(timezone.utc).timestamp()))
    nonce = uuid4().hex
    number = str(sequence)
    message = "\n".join((method, path, sender, target, number, stamp, nonce,
                         hashlib.sha256(body).hexdigest())).encode()
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    return {"X-DNS-Node": sender, "X-DNS-Target": target,
            "X-DNS-Sequence": number, "X-DNS-Timestamp": stamp,
            "X-DNS-Nonce": nonce, "X-DNS-Signature": digest}


def endpoint(base):
    parts = urlsplit(base)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or parts.path.rstrip("/") != PATH):
        raise ValueError("Use an HTTPS base URL ending in /node-sync/v1, without credentials or query")
    return base.rstrip("/")


def send(base, key, sender, target, method, suffix, sequence, body=b"", ca_file=None):
    path = PATH + suffix
    headers = signed(key, method, path, sender, target, sequence, body)
    if body:
        headers["Content-Type"] = "application/json"
    context = ssl.create_default_context(cafile=ca_file)
    request = Request(endpoint(base) + suffix, data=body if method == "POST" else None,
                      headers=headers, method=method)
    try:
        with urlopen(request, context=context, timeout=20) as response:
            raw = response.read(64 * 1024 + 1)
            if len(raw) > 64 * 1024:
                raise ValueError("Node response too large")
            return json.loads(raw)
    except HTTPError as error:
        try:
            detail = json.loads(error.read(2048)).get("detail", "node rejected request")
        except (ValueError, AttributeError):
            detail = "node rejected request"
        raise ValueError(f"Node returned HTTP {error.code}: {detail}") from None


def backup_from(path):
    path = Path(path)
    if path.stat().st_size > MAX_BODY - 1024:
        raise ValueError("DNS backup too large")
    backup = json.loads(path.read_bytes())
    if not isinstance(backup, dict) or backup.get("format") != "kontur-dns-settings" or backup.get("version") != 1:
        raise ValueError("Expected a Контур DNS settings export")
    settings = backup.get("settings")
    if not isinstance(settings, dict) or hashlib.sha256(canonical(settings)).hexdigest() != backup.get("checksum_sha256"):
        raise ValueError("DNS backup checksum mismatch")
    return backup


def follow_status(status, source_revision):
    """Avoid restaging the same source and stop if the follower has drifted."""
    if not status["last_peer_sequence"]:
        return None
    if status.get("last_peer_state") != "staged":
        raise ValueError("Follower has an interrupted push; inspect it before retrying")
    if status.get("last_peer_local_revision") != status.get("local_revision"):
        raise ValueError("Follower DNS settings changed locally since the last sync")
    if "last_peer_source_revision" not in status:
        raise ValueError("Follower must support reporting the source revision")
    applied = status.get("applied_revision") == status.get("local_revision")
    running = status.get("runtime_state") == "running"
    previous_source = status.get("last_peer_source_revision")
    if not applied or not running:
        raise ValueError("Follower is not serving its last synchronized DNS revision")
    if previous_source == source_revision:
        return {"state": "synchronized", "source_revision": source_revision,
                "local_revision": status["local_revision"]}
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("pair", help="generate a private sender key and follower peer file")
    provision.add_argument("--output-dir", required=True)
    provision.add_argument("--sender-id", required=True)
    provision.add_argument("--target-id", required=True)
    for name in ("status", "push", "reconcile"):
        action = commands.add_parser(name)
        action.add_argument("--url", required=True, help="https://follower.example/node-sync/v1")
        action.add_argument("--sender-id", required=True)
        action.add_argument("--target-id", required=True)
        action.add_argument("--key-file", required=True)
        action.add_argument("--ca-file")
        if name != "status":
            action.add_argument("--backup-file", required=True)
            action.add_argument("--bootstrap", action="store_true", help="allow first synchronization")
            if name == "push":
                action.add_argument("--operation", choices=("apply", "rollback"), default="apply")
    args = parser.parse_args()
    try:
        if args.command == "pair":
            pair(args.output_dir, args.sender_id, args.target_id)
            return
        if not IDENTITY.fullmatch(args.sender_id) or not IDENTITY.fullmatch(args.target_id):
            raise ValueError("Invalid node ID")
        key = key_from(args.key_file)
        status = send(args.url, key, args.sender_id, args.target_id, "GET", "/status", 0, ca_file=args.ca_file)
        if args.command == "status":
            print(json.dumps(status, ensure_ascii=False, indent=2))
            return
        if status.get("node_id") != args.target_id:
            raise ValueError("Follower node ID did not match the requested target")
        if status.get("last_peer_sequence") == 0 and not args.bootstrap:
            raise ValueError("First push requires --bootstrap after reviewing the follower status")
        if (status.get("last_peer_sequence", 0) > 0
                and status.get("last_peer_local_revision") != status.get("local_revision")):
            raise ValueError("Follower DNS settings changed locally since the last sync")
        backup = backup_from(args.backup_file)
        if args.command == "reconcile":
            result = follow_status(status, backup["source_revision"])
            if result is not None:
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return
        body = canonical({"operation": getattr(args, "operation", "apply"),
                          "expected_local_revision": status["local_revision"], "backup": backup})
        if len(body) > MAX_BODY:
            raise ValueError("DNS synchronization payload too large")
        result = send(args.url, key, args.sender_id, args.target_id, "POST", "/apply",
                      status["last_peer_sequence"] + 1, body, ca_file=args.ca_file)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, URLError, KeyError) as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    main()
