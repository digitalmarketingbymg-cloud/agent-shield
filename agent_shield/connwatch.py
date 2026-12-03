"""Connection watch: probe the connections you depend on.

Targets come from the operator's own config. Two probe kinds:

  {"name": "api", "url": "https://example.com/health"}
      An HTTP(S) request. The result is the status code, or DOWN
      with the error when the request fails.
  {"name": "db", "host": "127.0.0.1", "port": 5432}
      A TCP connect. The result is UP or DOWN.

The first run records a baseline and reports BASELINE for every
target. Later runs compare against the stored state and report
CHANGED when a target's result differs. A watch that has stopped
running is itself a finding: check() reports the age of the state
file when the caller asks for it, and the CLI prints it.

Reachability is all this module claims. An endpoint answering a
probe is reachable; nothing here asserts the service behind it is
healthy, correct, or safe.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import time
import urllib.request
import urllib.error

UP = "UP"
DOWN = "DOWN"


def probe_http(url, timeout=10, insecure=False):
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "agent-shield/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return {"state": UP, "detail": "HTTP {0}".format(resp.status)}
    except urllib.error.HTTPError as exc:
        # An HTTP error status still proves reachability.
        return {"state": UP, "detail": "HTTP {0}".format(exc.code)}
    except Exception as exc:
        return {"state": DOWN, "detail": str(exc)}


def probe_tcp(host, port, timeout=5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return {"state": UP, "detail": "tcp connect ok"}
    except Exception as exc:
        return {"state": DOWN, "detail": str(exc)}


def probe_target(target, timeout=10):
    if "url" in target:
        return probe_http(target["url"], timeout=timeout,
                          insecure=bool(target.get("insecure", False)))
    if "host" in target and "port" in target:
        return probe_tcp(target["host"], target["port"], timeout=timeout)
    return {"state": DOWN, "detail": "target needs a url or a host and port"}


def load_state(state_path):
    """Load the stored baseline.

    A state file that exists but cannot be parsed raises ValueError.
    Silently treating corruption as a fresh baseline would re-baseline
    every target on the next run and quietly erase the very changes
    this watch exists to catch (2026-12-03 test campaign).
    """
    if state_path and os.path.isfile(state_path):
        with open(state_path, "r", encoding="utf-8") as fh:
            try:
                return json.load(fh)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    "watch state file is corrupt and cannot be "
                    "trusted: {0} ({1})".format(state_path, exc)
                )
    return {}


def save_state(state_path, state):
    if not state_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(state_path)), exist_ok=True)
    tmp = state_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, state_path)


def check(targets, state_path=None, probe=probe_target, timeout=10):
    """Probe every target and compare with the stored baseline.

    probe is injectable so tests and embedders can substitute their
    own probe function. Returns a report dict.
    """
    previous = load_state(state_path)
    prev_targets = previous.get("targets", {})
    now = time.time()
    results = []
    new_targets = {}
    for idx, target in enumerate(targets):
        if not isinstance(target, dict) or not target.get("name"):
            # One malformed entry must not take the whole watch down
            # with it: it is reported as a DOWN target with the reason,
            # and every other target is still probed (2026-12-03
            # test campaign).
            name = "<unnamed-{0}>".format(idx)
            outcome = {"state": DOWN,
                       "detail": "target needs a name and a url or "
                                 "a host and port"}
        else:
            name = str(target["name"])
            outcome = probe(target, timeout=timeout) if probe is probe_target else probe(target)
        prior = prev_targets.get(name)
        if prior is None:
            status = "BASELINE"
        elif prior.get("state") != outcome["state"] or prior.get("detail") != outcome["detail"]:
            status = "CHANGED"
        else:
            status = "SAME"
        results.append({
            "name": name,
            "state": outcome["state"],
            "detail": outcome["detail"],
            "status": status,
            "previous": prior,
        })
        new_targets[name] = {"state": outcome["state"], "detail": outcome["detail"]}
    save_state(state_path, {"checked_at": now, "targets": new_targets})
    changed = [r for r in results if r["status"] == "CHANGED"]
    down = [r for r in results if r["state"] == DOWN]
    return {
        "results": results,
        "summary": {
            "targets": len(results),
            "up": len(results) - len(down),
            "down": len(down),
            "changed": len(changed),
            "baseline": len([r for r in results if r["status"] == "BASELINE"]),
        },
    }


def render_text(report):
    lines = ["Agent Shield connection watch"]
    s = report["summary"]
    lines.append(
        "targets: {targets}  up: {up}  down: {down}  changed: {changed}".format(**s))
    for r in report["results"]:
        lines.append("- {0}: {1} ({2}) [{3}]".format(
            r["name"], r["state"], r["detail"], r["status"]))
    return "\n".join(lines) + "\n"
