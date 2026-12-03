"""The labyrinth pattern: containment in miniature.

Three mechanisms, all local, all honest about their limits:

  Sealed compartments. A directory created with owner-only
  permissions (0700) plus a manifest of content hashes. The checker
  verifies permissions and manifest integrity. A compartment slows
  a wanderer down and proves tampering after the fact; it is not
  encryption and this module never calls it that.

  Decoys. Plausible-looking files and folders placed where real
  assets live, containing nothing of value. Their only job is to be
  touched by someone or something that has no business there.

  Canary tripwires. Each decoy carries a unique canary token the
  operator plants. The tripwire check compares every decoy against
  its recorded hash and modification time. A changed decoy is a
  TRIPPED wire: something modified it. Access-time checks are
  offered but reported as unreliable, because many systems mount
  with noatime or relatime; a quiet atime is never reported as
  proof that nothing looked.

Read docs/LABYRINTH.md for the full pattern, including what the
labyrinth deliberately never does (no counterattack, no tracking
of a visitor beyond the operator's own files).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import time

STATE_NAME = "labyrinth-state.json"


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _state_path(base_dir):
    return os.path.join(base_dir, STATE_NAME)


def _load_state(base_dir):
    path = _state_path(base_dir)
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            try:
                state = json.load(fh)
            except json.JSONDecodeError as exc:
                # Same rule as the connection watch: corrupt state
                # is a loud error, never a quiet fresh start
                # (round-2 campaign, D2-12).
                raise ValueError(
                    "labyrinth state file is corrupt and cannot be "
                    "trusted: {0} ({1})".format(path, exc)
                )
        if not isinstance(state, dict):
            raise ValueError(
                "labyrinth state file must contain a JSON object: "
                + path
            )
        # The maps inside the state need the same validation as the
        # state itself; a list-shaped "compartments" crashed the
        # check with an AttributeError (round-4 campaign, D4-3).
        for key in ("compartments", "decoys"):
            if key in state and not isinstance(state[key], dict):
                raise ValueError(
                    "labyrinth state file has an unexpected shape "
                    "and cannot be trusted: {0}".format(path)
                )
        return state
    return {"compartments": {}, "decoys": {}}


def _confined(base_dir, rel):
    """Resolve rel inside base_dir, refusing anything that escapes.

    The planting functions take operator-supplied names; without
    this check a "../" or absolute name wrote decoys and
    compartments outside the labyrinth entirely (round-2 campaign,
    D2-6).
    """
    # realpath, not abspath: a purely lexical check is defeated by
    # a symlink planted inside the base that points outside it
    # (round-3 campaign, D3-3). Resolving both sides through any
    # links that exist today closes that route; the deepest
    # existing ancestor is what realpath resolves, which is exactly
    # where a planted link would sit.
    base_real = os.path.realpath(base_dir)
    full = os.path.realpath(os.path.join(base_real, rel))
    if os.path.commonpath([base_real, full]) != base_real:
        raise ValueError(
            "path escapes the labyrinth base directory: {0!r}".format(rel)
        )
    return full


def _save_state(base_dir, state):
    path = _state_path(base_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def create_compartment(base_dir, name):
    """Create a sealed compartment and record its (empty) manifest."""
    comp_dir = _confined(base_dir, name)
    os.makedirs(comp_dir, exist_ok=True)
    os.chmod(comp_dir, 0o700)
    state = _load_state(base_dir)
    state["compartments"][name] = {"dir": comp_dir, "manifest": {}}
    _save_state(base_dir, state)
    return comp_dir


def seal_compartment(base_dir, name):
    """Snapshot the compartment's current contents into its manifest."""
    state = _load_state(base_dir)
    comp = state["compartments"][name]
    manifest = {}
    for root, _dirs, files in os.walk(comp["dir"]):
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, comp["dir"])
            manifest[rel] = _hash_file(full)
    comp["manifest"] = manifest
    _save_state(base_dir, state)
    return manifest


def plant_decoy(base_dir, rel_path, kind="document"):
    """Create a decoy file with a fresh canary token inside it.

    Returns the token. The token is the operator's secret tripwire
    string: if it ever shows up anywhere else (a search index, a
    paste, another system), something carried it there.
    """
    token = "CANARY-" + secrets.token_hex(16)
    full = _confined(base_dir, rel_path)
    os.makedirs(os.path.dirname(os.path.abspath(full)), exist_ok=True)
    if kind == "config":
        body = (
            "# Example configuration. Placeholder values only.\n"
            "service_name = decoy-service\n"
            "api_endpoint = https://example.invalid/api\n"
            "api_key = {0}\n".format(token)
        )
    elif kind == "notes":
        body = (
            "Working notes (draft)\n"
            "Reference code for this project: {0}\n"
            "Nothing in this file is operational.\n".format(token)
        )
    else:
        body = (
            "Draft document. Placeholder content.\n"
            "Document reference: {0}\n".format(token)
        )
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(body)
    st = os.stat(full)
    state = _load_state(base_dir)
    state["decoys"][rel_path] = {
        "sha256": _hash_file(full),
        "mtime": st.st_mtime,
        "token": token,
        "planted_at": time.time(),
    }
    _save_state(base_dir, state)
    return token


def check_tripwires(base_dir):
    """Verify compartments and decoys. Returns a list of findings.

    Each finding is a dict with a kind (COMPARTMENT-PERMS,
    COMPARTMENT-CHANGED, DECOY-MISSING, DECOY-TRIPPED, STATE-MISSING)
    and a detail. An empty list means every wire is exactly as
    planted, as far as hashes and timestamps can tell. A missing
    state file is itself a finding: without it there is nothing to
    verify against, and reporting all-clear would be failing open
    (2026-12-03 test campaign).
    """
    findings = []
    if not os.path.isfile(_state_path(base_dir)):
        return [{"kind": "STATE-MISSING", "target": str(base_dir),
                 "detail": "labyrinth state file is missing; "
                           "nothing can be verified"}]
    state = _load_state(base_dir)
    for name, comp in state.get("compartments", {}).items():
        comp_dir = comp["dir"]
        if not os.path.isdir(comp_dir):
            findings.append({"kind": "COMPARTMENT-MISSING", "target": name,
                             "detail": "compartment directory is gone"})
            continue
        mode = stat.S_IMODE(os.stat(comp_dir).st_mode)
        if mode != 0o700:
            findings.append({"kind": "COMPARTMENT-PERMS", "target": name,
                             "detail": "permissions are {0:o}, expected 700".format(mode)})
        for rel, expected_hash in comp.get("manifest", {}).items():
            full = os.path.join(comp_dir, rel)
            if not os.path.isfile(full):
                findings.append({"kind": "COMPARTMENT-CHANGED", "target": name,
                                 "detail": "manifest file missing: " + rel})
            elif _hash_file(full) != expected_hash:
                findings.append({"kind": "COMPARTMENT-CHANGED", "target": name,
                                 "detail": "content changed: " + rel})
        # Files the manifest does not record are findings too: a
        # sealed compartment that gains a file has been opened by
        # someone. The 2026-12-03 campaign found additions were
        # previously invisible to this check.
        actual = set()
        for root, _dirs, files in os.walk(comp_dir):
            for fname in files:
                actual.add(os.path.relpath(os.path.join(root, fname), comp_dir))
        for rel in sorted(actual - set(comp.get("manifest", {}))):
            findings.append({"kind": "COMPARTMENT-CHANGED", "target": name,
                             "detail": "unrecorded file present: " + rel})
    for rel, decoy in state.get("decoys", {}).items():
        full = os.path.join(base_dir, rel)
        if not os.path.isfile(full):
            findings.append({"kind": "DECOY-MISSING", "target": rel,
                             "detail": "decoy file is gone"})
            continue
        if _hash_file(full) != decoy["sha256"]:
            findings.append({"kind": "DECOY-TRIPPED", "target": rel,
                             "detail": "decoy content changed since planting"})
        elif os.stat(full).st_mtime != decoy["mtime"]:
            findings.append({"kind": "DECOY-TRIPPED", "target": rel,
                             "detail": "decoy modification time changed since planting"})
    return findings


def render_text(findings):
    if not findings:
        return "Labyrinth check: all compartments sealed, all decoys untouched.\n"
    lines = ["Labyrinth check: {0} finding(s)".format(len(findings))]
    for f in findings:
        lines.append("- [{0}] {1}: {2}".format(f["kind"], f["target"], f["detail"]))
    return "\n".join(lines) + "\n"
