# Agent Shield

A small, local security toolkit for a small operator's app estate:
the kind of estate one person or a tiny team runs, where the same
person is the developer, the sysadmin, and the security department.

Agent Shield runs entirely on your own machine, with the Python
standard library only. It installs nothing, phones nowhere, and
uploads nothing. You supply your own inventory, your own advisory
feed file, and your own configuration. Every example in this
repository uses placeholder values.

Agent Shield is released under the Apache License 2.0 (see LICENSE).

## Tested before it was released

Before this release, Agent Shield went through an adversarial test
campaign against itself: 59 attack and stress probes across six
classes (version-range edge cases, planted data and matcher
honesty, intake gate attacks, labyrinth tampering, connection
watch failure modes, and CLI exit codes). The first pass breached
8 probes and partially passed 5 more. Every one of those defects
was fixed in the code, and each probe became a permanent
regression test. The suite now runs 63 tests, all passing. The
full campaign record, including every defect found and the honest
limits that remain, is in SHIP-REVIEW.md.

v1.0.1 continues that campaign: four more rounds (120 further
probes) under a test-repair-test rule that only stops when a full
round finds nothing. Rounds 2 to 4 found and fixed 21 more defect
groups; round 5 found nothing. Across all five rounds: 179 probes,
34 defect groups fixed, and the suite now runs 93 tests, all
passing. The rounds 2-5 record is in SHIP-REVIEW.md.

## What v1 does

**Advisory matching (the watcher).** You keep a JSON inventory of
the software you run: components, packages, versions. You point
Agent Shield at a public-format advisory feed file. The matcher
compares every installed version against every advisory's affected
range and reports, per package:

- EXPOSED: the installed version falls inside an advisory's
  affected range. The report names the advisory, its severity, and
  the fixed version when the feed provides one.
- NOT EXPOSED: the feed names the package and the installed version
  is outside every affected range.
- Packages the feed does not name are counted separately. A thin
  feed never produces a falsely reassuring report, and a version
  string the matcher cannot parse is reported as UNPARSED, never
  counted as safe.

**Intake gate.** Files arriving from outside (downloads, uploads,
attachments, shared folders) get scanned before use, in layers:

- Structural checks, built in: magic bytes versus extension,
  executable content hiding behind a harmless extension, archive
  members inspected without extraction (nested archives,
  executable members, encrypted members, paths that escape the
  archive), empty and oversize flags.
- ClamAV, when you have it: the gate shells out to your own local
  clamscan. Files are never uploaded to any cloud scanner. When
  ClamAV is missing or errors, the layer reports UNAVAILABLE and
  no file can earn a top verdict from silence.
- Quarantine: a blocked file is copied to a quarantine folder with
  its hash in the name. The original is never moved or deleted.
- Scan-once sweeps: a hash-keyed state file means an unchanged
  file is never re-scanned and a changed file is treated as a new
  arrival.

**Connection watch.** A short list of connections you depend on
(web endpoints, database ports, your own services) is probed on
demand. The first run records a baseline. Later runs report what
changed and what is down. Reachability is all it claims: a probe
answering means the door answered, not that the house is in order.

**The labyrinth (containment pattern).** Sealed compartments
(owner-only folders with hash manifests), decoy files containing
nothing of value, and canary tripwires that prove when a decoy was
modified. The pattern is documented in docs/LABYRINTH.md, including
what it deliberately never does.

## What v1 does not do

- It does not fetch advisories by itself. You bring a feed file in
  the documented format (see agent_shield/advisories.py). Turning a
  public feed such as an OSV export into that shape is a small
  conversion you control.
- It does not patch, update, or repair anything. It reports
  EXPOSED; fixing is your job or your automation's job.
- It does not scan with a cloud antivirus, and it does not work at
  all as a general-purpose malware scanner. The structural checks
  catch structural lies (wrong type, hidden executables, hostile
  archive shapes). Signature detection is ClamAV's layer, present
  only when you install ClamAV.
- It does not monitor in real time. Each tool runs when invoked,
  by you or by your scheduler.
- Verdicts are scoped attestations. PASS means no findings from
  the checks that ran, and every result names the layers that ran.
  PASS never means proven safe.

## Quick start

Requires Python 3.9 or newer. No dependencies.

    git clone https://github.com/digitalmarketingbymg-cloud/agent-shield.git
    cd agent-shield
    cp config.example.json config.json
    # edit config.json: replace every placeholder with your own values

Try the matcher against the bundled fictional examples:

    python -m agent_shield --config config.json match

Scan a folder of incoming files:

    python -m agent_shield --config config.json intake ./incoming

Probe your watched connections:

    python -m agent_shield --config config.json watch

Plant a starter labyrinth and check it later:

    python -m agent_shield --config config.json labyrinth init
    python -m agent_shield --config config.json labyrinth check

Every command prints a plain report, supports --json, and uses
exit codes: 0 for no adverse findings, 1 for adverse findings,
2 when the command could not run. A gate that cannot run never
exits 0.

## Configuration

config.example.json shows every setting with placeholder values:

- inventory_file, advisory_feed_file: your inventory and feed.
- intake_paths, quarantine_dir, intake_state_file, intake_max_bytes,
  clamscan_path (null means find clamscan on PATH).
- watch_targets, watch_state_file: what to probe and where the
  baseline lives.
- labyrinth_dir: where compartments and decoys are planted.

## Tests

    python -m unittest discover -s tests -v

The suite (93 tests) covers version range matching, the advisory
matcher, the intake gate (including a hostile archive and a
disguised executable), the connection watch baseline and change
logic, the labyrinth tripwires, and the adversarial regression
suite banked from the pre-release attack campaign.

## Design rules this project keeps

- Local only. No telemetry, no accounts, no network calls except
  the probes you configure in the connection watch.
- Honest degradation. A missing engine is reported as missing, in
  the verdict, every time.
- Worse verdict governs. When layers disagree, the worse one wins.
- Nothing of yours is in here. The repository ships generic engines
  and placeholder examples only. Your inventory, your thresholds,
  your state files, and your logs are created on your machine, by
  your runs, and are yours.

## Built by Matt Garcia

Agent Shield was built by Matt Garcia, an operator who runs his
own fleet of apps and services and needed security tooling sized
for a one-person security department. He built it to protect his
own estate first, then released the foundation so other small
operators could run the same checks.

Agent Shield is released by My AI Trained. This open edition is
the foundation: the generic engines, the containment pattern, and
the test record. The private Guardian build behind it keeps the
live tuning, the integrations, and the repair automation, and is
not part of this release.
