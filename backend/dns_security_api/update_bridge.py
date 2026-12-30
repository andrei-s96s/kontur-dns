"""Local-only protocol for the host updater. No HTTP endpoint or shell execution."""
import json
import os
import re
import sys
from time import time

from . import cluster, maintenance


def handle(request):
    state = cluster.load()
    result = {"role": state["role"], "id": state.get("id"), "peers": list(state.get("peers", {})),
              "version": os.getenv("DNS_SECURITY_BUILD", "")}
    if request == {}:
        return result
    if state["role"] != "master":
        raise ValueError("master required")
    job = maintenance.read("update-job.json")
    if "offer" in request:
        tag = request["offer"]
        if tag and not re.fullmatch(maintenance.VERSION, tag):
            raise ValueError("invalid version")
        maintenance.write("update-worker.json", {"seen": int(time()), "target": tag})
    elif (job and job["id"] == request.get("id") and request.get("stage") in
          {"checking", "replica", "master", "verifying", "failed", "done"}):
        maintenance.write("update-progress.json", {"id": job["id"], "stage": request["stage"]})
    else:
        raise ValueError("invalid transition")
    return {**result, "job": job, "stage": maintenance.status()["stage"]}


if __name__ == "__main__":
    print(json.dumps(handle(json.load(sys.stdin))))
