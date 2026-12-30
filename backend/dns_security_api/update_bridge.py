"""Local-only protocol for the host updater. No HTTP endpoint or shell execution."""
import json
import os
import re
import sys
import shutil
from time import time

from . import cluster, maintenance


def handle(request):
    state = cluster.load()
    result = {"role": state["role"], "id": state.get("id"), "peers": list(state.get("peers", {})),
              "version": os.getenv("DNS_SECURITY_BUILD", "")}
    result["free"] = shutil.disk_usage(maintenance.storage.STATE).free
    if request == {}:
        return result
    if state["role"] != "master":
        raise ValueError("master required")
    job = maintenance.read("update-job.json")
    if "offer" in request:
        tag = request["offer"]
        if tag and not re.fullmatch(maintenance.VERSION, tag):
            raise ValueError("invalid version")
        maintenance.write("update-worker.json", {"seen": int(time()), "target": tag, "automatic": request.get("automatic") is True})
    elif (job and job["id"] == request.get("id") and request.get("stage") in
          {"checking", "replica", "master", "verifying", "failed", "done"}):
        if request["stage"] in {"done", "failed"}:
            items = maintenance.read("update-history.json").get("items", [])
            entry = {**job, "stage": request["stage"], "finished": int(time())}
            maintenance.write("update-history.json", {"items": [entry] + [i for i in items if i["id"] != job["id"]][:19]})
        maintenance.write("update-progress.json", {"id": job["id"], "stage": request["stage"]})
    else:
        raise ValueError("invalid transition")
    return {**result, "job": job, "stage": maintenance.status()["stage"]}


if __name__ == "__main__":
    print(json.dumps(handle(json.load(sys.stdin))))
