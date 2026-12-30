"""Keep release metadata, landing page and operator guides in step."""
import json
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleaseDocsTests(unittest.TestCase):
    def test_release_metadata(self):
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        for name in ("package.json", "package-lock.json"):
            data = json.loads((ROOT / "frontend" / name).read_text())
            self.assertEqual(data["version"], version, name)
            if name == "package-lock.json":
                self.assertEqual(data["packages"][""]["version"], version)
        readme = (ROOT / "README.md").read_text()
        self.assertIn(f"## Что нового в [v{version}](https://github.com/andrei-s96s/kontur-dns/releases/tag/v{version})", readme)
        self.assertIn(f"## Версия v{version}\n", (ROOT / "docs/STATUS.md").read_text())
        self.assertIn(f"(docs/images/dashboard.png?v={version})", readme)

    def test_recursor_source_matches_image(self):
        script = (ROOT / "deploy/package-powerdns-source.sh").read_text()
        image = re.search(r"^base=(.+)$", script, re.M)[1]
        version = re.search(r"^version=(.+)$", script, re.M)[1]
        self.assertIn(f"FROM {image}\n", (ROOT / "dns-engine/Containerfile").read_text())
        self.assertIn(f"pdns-recursor-{version}-corresponding-source.tar.gz", (ROOT / "docs/POWERDNS_SOURCE.md").read_text())

    def test_guide_links(self):
        for doc in (ROOT / "README.md", ROOT / "docs/README.md"):
            for link in re.findall(r"\]\(([^)]+)\)", doc.read_text()):
                if "://" in link:
                    continue
                name, _, fragment = link.partition("#")
                path = doc.parent / name.partition("?")[0]
                self.assertTrue(path.is_file(), link)
                if fragment:
                    headings = re.findall(r"^#+ (.+)$", path.read_text(), re.M)
                    self.assertIn(fragment, [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings])
