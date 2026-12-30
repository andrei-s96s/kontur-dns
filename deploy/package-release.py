#!/usr/bin/env python3
"""Assemble the installer archive from the exact image digests published by CI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tarfile
from tempfile import TemporaryDirectory

import yaml

ROOT = Path(__file__).resolve().parent.parent
IMAGES = ("api", "web", "dns-recursor", "clickhouse")
IMAGE = r"[a-z0-9][a-z0-9./_:-]*@sha256:[a-f0-9]{64}"
RELEASE = r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?"
DEPLOY = ("install.py", "prepare-host.py", "preflight.py", "dns_probe.py", "client-probe.py",
          "compose.lan.yml", "compose.https.yml", "nginx-lan.conf", "nginx-doh.conf",
          "nginx-redirect.conf", "clickhouse-local.xml", "node-sync.py", "update-production.sh", "rolling_update.py", "kontur-rolling.service", "kontur-rolling.timer",
          "operations.py", "kontur-operations.service", "kontur-operations.timer",
          "backup-events.sh", "kontur-events.service", "kontur-events.timer")


def package(version, images, output, image_archive=None):
    if not re.fullmatch(RELEASE, version):
        raise ValueError("invalid release tag")
    if not isinstance(images, dict) or images.keys() != set(IMAGES) or any(
        not isinstance(image, str) or not re.fullmatch(IMAGE, image) for image in images.values()
    ):
        raise ValueError("every release image must be pinned by SHA-256 digest")
    compose = yaml.safe_load((ROOT / "deploy/compose.yml").read_text())
    local_images = {}
    for service, image in images.items():
        config = compose["services"][service]
        config.pop("build", None)
        if image_archive:
            local_images[service] = f"kontur-dns-release-{service}:{version}"
            config["image"] = local_images[service]
            config["pull_policy"] = "never"
        else:
            config["image"] = image

    output.mkdir(parents=True, exist_ok=True)
    name = f"kontur-dns-{version}-linux-amd64"
    archive = output / f"{name}.tar.gz"
    with TemporaryDirectory() as temporary:
        bundle = Path(temporary) / name
        (bundle / "deploy").mkdir(parents=True)
        (bundle / "docs").mkdir()
        for filename in DEPLOY:
            shutil.copyfile(ROOT / "deploy" / filename, bundle / "deploy" / filename)
        compose["services"]["api"].setdefault("environment", {})["DNS_SECURITY_BUILD"] = version
        environment = compose["services"]["api"]["environment"]
        script = (ROOT / "deploy/package-powerdns-source.sh").read_text()
        environment["KONTUR_RECURSOR_BUILD"] = re.search(r"^version=([0-9.]+)$", script, re.M)[1]
        environment["KONTUR_CLICKHOUSE_BUILD"] = yaml.safe_load(
            (ROOT / "deploy/compose.yml").read_text())["services"]["clickhouse"]["image"].split(":")[-1]
        # Older updaters cannot export SQLite when rolling back a failed upgrade.
        compose["services"]["api"]["environment"]["DNS_SECURITY_CONTROL_SCHEMA"] = (
            "${DNS_SECURITY_CONTROL_SCHEMA:?Install the new Update.sh before upgrading to SQLite}"
        )
        lan = yaml.safe_load((ROOT / "deploy/compose.lan.yml").read_text())
        ingress = lan["services"]["dns-ingress"]
        ingress.pop("build")
        for key in ("image", "pull_policy"):
            if key in compose["services"]["dns-recursor"]:
                ingress[key] = compose["services"]["dns-recursor"][key]
        (bundle / "deploy/compose.lan.yml").write_text(yaml.safe_dump(lan, sort_keys=False))
        for filename in ("INSTALL_UBUNTU_DEBIAN.txt", *(p.name for p in sorted((ROOT / "docs").glob("*.md")))):
            shutil.copyfile(ROOT / "docs" / filename, bundle / "docs" / filename)
        shutil.copyfile(ROOT / "LICENSE", bundle / "LICENSE")
        (bundle / "deploy/compose.yml").write_text(yaml.safe_dump(compose, sort_keys=False))
        manifest = {"control_schema": 1, "cluster_protocol": 1, "version": version, "platform": "linux/amd64", "images": images}
        if local_images:
            manifest["image_archive"] = image_archive.name
            manifest["local_images"] = local_images
        (bundle / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        with tarfile.open(archive, "w:gz") as release:
            release.add(bundle, arcname=name)
    entries = []
    for artifact in [archive] + ([image_archive] if image_archive else []):
        with artifact.open("rb") as stream:
            entries.append(f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {artifact.name}\n")
    (output / "SHA256SUMS").write_text("".join(entries))
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--image-archive", type=Path)
    args = parser.parse_args()
    print(package(args.version, json.loads(args.images.read_text()), args.output, args.image_archive))
