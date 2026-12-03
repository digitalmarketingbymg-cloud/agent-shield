"""Command line interface.

  python -m agent_shield --config config.json match
  python -m agent_shield --config config.json intake [PATH]
  python -m agent_shield --config config.json watch
  python -m agent_shield --config config.json labyrinth init
  python -m agent_shield --config config.json labyrinth check

Exit codes: 0 = no adverse findings, 1 = adverse findings present,
2 = the command itself could not run (missing config, missing input).
A gate that cannot run must never exit 0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import advisories as advisories_mod
from . import connwatch, intake, labyrinth, matcher
from .inventory import load_inventory


def _load_config(path):
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def cmd_match(args, config):
    inv_file = args.inventory or config.get("inventory_file")
    feed_file = args.feed or config.get("advisory_feed_file")
    if not inv_file or not feed_file:
        print("match needs an inventory file and an advisory feed file "
              "(flags or config)", file=sys.stderr)
        return 2
    inv = load_inventory(inv_file)
    feed = advisories_mod.load_advisories(feed_file)
    report = matcher.match(inv, feed)
    if args.json:
        print(json.dumps(report, indent=1, sort_keys=True))
    else:
        print(matcher.render_text(report), end="")
    # UNPARSED packages were not assessed; a run that could not assess
    # everything must not exit as though it found nothing wrong.
    if report["summary"]["exposed"] or report["summary"]["unparsed"]:
        return 1
    return 0


def cmd_intake(args, config):
    target = args.path or (config.get("intake_paths") or [None])[0]
    if not target:
        print("intake needs a path (argument or intake_paths in config)",
              file=sys.stderr)
        return 2
    clamscan = intake.find_clamscan(config.get("clamscan_path"))
    quarantine = config.get("quarantine_dir", "quarantine")
    state = config.get("intake_state_file")
    max_bytes = int(config.get("intake_max_bytes", intake.DEFAULT_MAX_BYTES))
    results, skipped = intake.scan_path(
        target, quarantine_dir=quarantine, clamscan_path=clamscan,
        max_bytes=max_bytes, state_path=state)
    if args.json:
        print(json.dumps({"results": results, "skipped": skipped},
                         indent=1, sort_keys=True))
    else:
        print(intake.render_text(results, skipped), end="")
    # Any non-PASS verdict is a finding, including WARN (for example
    # the antivirus layer being unavailable). Exit 0 is reserved for
    # a sweep where every file actually passed.
    if any(r["verdict"] != intake.PASS for r in results):
        return 1
    return 0


def cmd_watch(args, config):
    targets = config.get("watch_targets") or []
    if not targets:
        print("watch needs watch_targets in config", file=sys.stderr)
        return 2
    report = connwatch.check(targets, state_path=config.get("watch_state_file"))
    if args.json:
        print(json.dumps(report, indent=1, sort_keys=True))
    else:
        print(connwatch.render_text(report), end="")
    if report["summary"]["down"] or report["summary"]["changed"]:
        return 1
    return 0


def cmd_labyrinth(args, config):
    base = config.get("labyrinth_dir")
    if not base:
        print("labyrinth needs labyrinth_dir in config", file=sys.stderr)
        return 2
    os.makedirs(base, exist_ok=True)
    if args.action == "init":
        comp = labyrinth.create_compartment(base, "vault")
        labyrinth.plant_decoy(base, os.path.join("notes", "project-notes.txt"),
                              kind="notes")
        labyrinth.plant_decoy(base, os.path.join("config", "service.conf"),
                              kind="config")
        labyrinth.seal_compartment(base, "vault")
        print("Labyrinth planted at {0}".format(base))
        print("Compartment: {0} (owner-only, sealed manifest)".format(comp))
        print("Decoys planted with canary tokens. Keep the state file "
              "({0}) private: it holds the tokens.".format(
                  os.path.join(base, labyrinth.STATE_NAME)))
        return 0
    findings = labyrinth.check_tripwires(base)
    if args.json:
        print(json.dumps(findings, indent=1, sort_keys=True))
    else:
        print(labyrinth.render_text(findings), end="")
    return 1 if findings else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agent_shield")
    parser.add_argument("--config", default=None,
                        help="path to a JSON config file")
    sub = parser.add_subparsers(dest="command", required=True)

    p_match = sub.add_parser("match", help="match advisories against inventory")
    p_match.add_argument("--inventory", default=None)
    p_match.add_argument("--feed", default=None)
    p_match.add_argument("--json", action="store_true")
    p_match.set_defaults(func=cmd_match)

    p_intake = sub.add_parser("intake", help="scan incoming files")
    p_intake.add_argument("path", nargs="?", default=None)
    p_intake.add_argument("--json", action="store_true")
    p_intake.set_defaults(func=cmd_intake)

    p_watch = sub.add_parser("watch", help="probe watched connections")
    p_watch.add_argument("--json", action="store_true")
    p_watch.set_defaults(func=cmd_watch)

    p_lab = sub.add_parser("labyrinth", help="containment pattern tools")
    p_lab.add_argument("action", choices=["init", "check"])
    p_lab.add_argument("--json", action="store_true")
    p_lab.set_defaults(func=cmd_labyrinth)

    args = parser.parse_args(argv)
    try:
        config = _load_config(args.config)
    except Exception as exc:
        print("could not read config: " + str(exc), file=sys.stderr)
        return 2
    try:
        return args.func(args, config)
    except FileNotFoundError as exc:
        print("missing input: " + str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print("command failed: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
