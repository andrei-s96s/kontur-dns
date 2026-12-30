"""Compare the packaged Recursor with stable upstream sources and the security poll."""
from pathlib import Path
import os
import re
import subprocess
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "https://downloads.powerdns.com/releases/"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def releases(index, current):
    versions = {tuple(map(int, v.split("."))) for v in
                re.findall(r'href="pdns-recursor-(' + VERSION + r')\.tar\.(?:xz|bz2|gz)"', index)}
    series = {v for v in versions if v[:2] == current[:2]}
    if not series or current not in versions:
        raise RuntimeError("Cannot confirm current Recursor version in upstream release index")
    return max(series), max(versions)


def poll(current):
    name = f"recursor-{current}.security-status.secpoll.powerdns.com."
    reply = subprocess.check_output(["dig", "+short", "+time=5", "+tries=3", "TXT", name], text=True)
    match = re.search(r'^"([123])(?: |")', reply, re.M)
    if not match:
        raise RuntimeError("PowerDNS security poll returned no status")
    return int(match[1])


def number(version):
    return ".".join(map(str, version))


def main():
    script = (ROOT / "deploy/package-powerdns-source.sh").read_text()
    current = re.search(r"^version=(" + VERSION + r")$", script, re.M)[1]
    pinned = tuple(map(int, current.split(".")))
    with urlopen(SOURCE, timeout=35) as response:
        patch, latest = releases(response.read().decode(), pinned)
    status = poll(current)
    labels = {1: "OK", 2: "рекомендуется обновление", 3: "требуется обновление"}
    report = (f"PowerDNS Recursor **{current}** · последняя версия ветки **{number(patch)}** · "
              f"последний стабильный выпуск **{number(latest)}** · статус безопасности **{status} ({labels[status]})**.")
    print(report)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(report, file=out)
    if latest > pinned or status > 1:
        print("::warning::" + report)
        if "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                print(f"report={report}", file=out)


if __name__ == "__main__":
    main()
