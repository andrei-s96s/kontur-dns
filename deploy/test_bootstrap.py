"""Exercise the verified release bundle extraction and installed file modes."""
import io
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest


class BootstrapPermissionsTest(unittest.TestCase):
    @unittest.skipUnless(
        b"GNU tar" in subprocess.run(["tar", "--version"], capture_output=True).stdout,
        "The Ubuntu/Debian installer uses GNU tar",
    )
    def test_clickhouse_config_is_readable_with_restrictive_umask(self):
        script = Path(__file__).with_name("bootstrap.sh").read_text()
        unpack = script[script.index('bundle="$work/'):script.index("\nmissing=()")]
        copy = next(line for line in script.splitlines() if 'cp -a -- "$bundle/."' in line)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with tarfile.open(work / "bundle.tar.gz", "w:gz") as archive:
                for name, mode in (
                    ("bundle/deploy/clickhouse-local.xml", 0o644),
                    ("bundle/deploy/other-public-file", 0o644),
                ):
                    body = b"<clickhouse/>"
                    member = tarfile.TarInfo(name)
                    member.mode, member.size = mode, len(body)
                    archive.addfile(member, io.BytesIO(body))
            destination = work / "installed"
            private = work / "private"
            private.mkdir(mode=0o700)
            env = {**os.environ, "work": str(work), "archive": "bundle.tar.gz",
                   "destination": str(destination), "private": str(private)}
            subprocess.run(["bash", "-eu", "-c",
                            'umask 077; root=(); mkdir -- "$destination"; '
                            'touch "$private/password" "$private/host.env"\n' + unpack + "\n" + copy],
                           env=env, check=True)
            mode = lambda path: stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode(destination / "deploy/clickhouse-local.xml"), 0o644)
            self.assertEqual(mode(destination / "deploy/other-public-file"), 0o600)
            self.assertEqual(mode(private), 0o700)
            self.assertEqual(mode(private / "password"), 0o600)
            self.assertEqual(mode(private / "host.env"), 0o600)
