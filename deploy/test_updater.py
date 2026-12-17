import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.private = self.root / "private"
        self.private.mkdir()
        (self.private / "host.env").write_text("DNS_SECURITY_WEB_PORT=18741\n")
        (self.private / "install-state.json").write_text(json.dumps(
            dict(project="custom-dns", bundle=str(self.root), status="ready")))
        (self.root / "deploy").mkdir()
        (self.root / "deploy/compose.yml").touch()
        self.program("curl", "cat releases.json")
        self.program("docker", 'echo "$@" >>calls; echo fixture')
        self.version("v0.1.0-alpha.9")

    def version(self, tag):
        (self.root / "release-manifest.json").write_text(json.dumps({"version": tag}))

    def program(self, name, body):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o700)

    def invoke(self, *args):
        return subprocess.run(["bash", str(Path(__file__).resolve().with_name("update-production.sh")),
                               "--config", str(self.private), *args], cwd=self.root, capture_output=True,
                              text=True, stdin=subprocess.DEVNULL,
                              env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"})

    def test_discovery(self):
        def release(tag):
            names = ["SHA256SUMS", f"kontur-dns-{tag}-linux-amd64.tar.gz",
                     f"kontur-dns-{tag}-images-linux-amd64.tar.gz"]
            return dict(tag_name=tag, draft=False, prerelease="-" in tag,
                        assets=[dict(name=n, state="uploaded") for n in names])
        items = [release("v0.1.0-alpha.10"), release("v0.1.0-alpha.9"),
                 dict(release("v0.2.0"), draft=True), dict(release("v0.3.0"), assets=[])]
        path = self.root / "releases.json"
        path.write_text(json.dumps(items))
        result = self.invoke("--available")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("→ v0.1.0-alpha.10", result.stdout)
        self.assertNotEqual(self.invoke().returncode, 0)
        self.version("v0.0.9")
        self.assertIn("Новых выпусков", self.invoke("--available").stdout)
        items.append(release("v0.1.0"))
        path.write_text(json.dumps(items))
        self.assertIn("→ v0.1.0", self.invoke("--available").stdout)
        self.assertFalse((self.root / "calls").exists())

    def test_missing_data_path_blocks_update(self):
        state = self.private / "install-state.json"
        state.write_text(json.dumps({**json.loads(state.read_text()),
                                     "data_directory": str(self.root / "data"), "analytics": "local"}))
        result = self.invoke("--latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Отсутствует каталог данных", result.stderr)
        self.assertFalse((self.root / "calls").exists())

    def test_overlay_mismatch_stops_before_download(self):
        result = self.invoke("v0.1.0-alpha.20")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Состав Compose", result.stderr)
        calls = (self.root / "calls").read_text()
        self.assertIn("-p custom-dns", calls)
        self.assertNotIn(" up ", calls)
