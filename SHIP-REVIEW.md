# Ship Review: Agent Shield v1 (working name)

Status: built locally, tested, NOT published. No repository has been
created anywhere public, nothing has been pushed, and no announcement
exists. Publishing is a separate decision for the owner.

## What is in the repo

Path: ~/workspace/open-source/agent-shield/

- README.md: what it is, who it is for, quick start, and an honest
  limits section (what v1 does not do).
- LICENSE: Apache License 2.0, full text.
- SHIP-REVIEW.md: this file.
- pyproject.toml: standard packaging metadata, console entry point.
- config.example.json: every setting, placeholder values only.
- examples/inventory.example.json and examples/advisories.example.json:
  fictional example data used by the quick start and one test.
- docs/LABYRINTH.md: the containment pattern, written out in full,
  including its limits and its never-do list.
- agent_shield/ package, Python standard library only, no dependencies:
  - inventory.py: loads a user-supplied inventory JSON (components
    with packages and runtimes, or a flat package list).
  - versioning.py: version parsing and range matching (exact,
    comparators, compound ranges, double-pipe alternatives,
    wildcards). Documented simplification: pre-release suffixes are
    stripped before comparison.
  - advisories.py: loads the documented public-format advisory feed.
  - matcher.py: EXPOSED / NOT EXPOSED verdicts. Packages the feed
    does not name are counted separately and never claimed safe.
    Unparsable versions are reported UNPARSED, never counted safe.
  - intake.py: the intake gate. Structural checks (magic bytes
    versus extension, disguised executables, archive members
    inspected without extraction, traversal names block), a ClamAV
    layer that shells to the operator's local clamscan and reports
    UNAVAILABLE honestly when absent (the verdict ceiling without
    it is WARN), quarantine by copy (originals never moved or
    deleted), and hash-keyed scan-once sweep state.
  - connwatch.py: connection watch. HTTP and TCP probes against
    config targets, baseline on first run, CHANGED and DOWN
    reported after. Claims reachability only.
  - labyrinth.py: sealed compartments (0700 plus hash manifest),
    decoy planting with unique canary tokens, tripwire checking
    (modification detected; reading honestly reported as not
    reliably detectable).
  - cli.py: one command surface (match, intake, watch, labyrinth)
    with plain and JSON output and honest exit codes (a gate that
    cannot run exits 2, never 0).
- tests/: unit tests across all five modules plus the adversarial
  regression suite, standard unittest. The published v1.0.0 tree
  carries 63; the current local tree carries 93 after the
  rounds 2-5 addendum below.

## Test results

Command: python3 -m unittest discover -s tests
Result (after the 2026-12-03 campaign below): Ran 63 tests, OK.
All 63 pass. After the rounds 2-5 repairs in the addendum below:
Ran 93 tests, OK. All 93 pass on the local tree.
CLI smoke tests were also run end to end against the bundled
examples: match reported 2 EXPOSED with fixed versions, intake
blocked a disguised executable and quarantined a copy, a second
intake sweep skipped both unchanged files, labyrinth init and
check passed, a tampered decoy tripped its wire, and the watch
recorded a baseline.

## Adversarial test campaign, 2026-12-03

Ordered by the owner before any release decision: functional deep
tests plus hacking-bot probes against the package itself (own code
only, local fixtures, EICAR and hand-crafted structural fakes, no
real malware). Harness and full pre/post-fix probe output:
~/workspace/open-source/agent-shield-test-runs/run-2026-12-03/

- Baseline: 41 tests, all passing, verified before probing.
- 59 probes run across six classes: versioning (9), planted-data /
  matcher honesty (8), intake gate (22), labyrinth (7), connwatch
  (6), CLI exit codes (7). Verdicts at first run: 31 HELD,
  15 FLAGGED (safe-direction or documented behavior), 5 PARTIAL,
  8 BREACHED.
- Every BREACHED and PARTIAL probe was fixed in the package code
  and banked as a permanent regression test (22 new tests in
  tests/test_adversarial_regressions.py). Final suite: 63 tests,
  all passing, and a post-fix probe re-run confirms every fixed
  probe now behaves correctly.

Defects found and fixed:

1. Versioning: a wildcard in a non-final position ("1.x.3")
   matched every version with the right first component. It now
   matches exactly one component; later components must still
   match.
2. Matcher honesty: an advisory whose affected range was garbage
   ("banana") or missing entirely silently produced a NOT EXPOSED
   verdict. The feed loader now rejects unusable ranges (and
   entries missing id/package) with a ValueError, so a bad feed
   fails closed at load time instead of issuing false reassurance.
   Unsupported range syntax (npm hyphen ranges, "!=") is likewise
   rejected loudly rather than silently never matching.
3. Intake: archive member path checks split only on "/", so
   backslash traversal ("..\escape.txt"), Windows drive-letter
   paths ("C:\evil", "C:/evil"), and tar backslash members passed
   silently. All forms now BLOCK.
4. Intake: symlink members in zip files and symlink/hardlink
   members in tar files were not checked at all. They are now
   flagged, and BLOCK when the target points outside the archive.
5. Intake: archive member inspection keyed on the file extension,
   so a zip renamed .pdf skipped member inspection. The parser now
   follows the detected content kind.
6. Intake: a traversal member hidden inside a nested zip was
   invisible. Nested archives are now inspected recursively to a
   bounded depth (3 levels, members up to 10 MB read into memory);
   past the bounds the member is still flagged as a nested archive.
7. Intake: total archive expansion was never measured. Member
   sizes are now summed and a total beyond the scan size cap draws
   a WARN (decompression-bomb shape).
8. Intake: plain tar files drew a spurious "content looks like
   tar" WARN because the tar kind had no allowed-extension entry.
9. Labyrinth: files ADDED to a sealed compartment after sealing
   were invisible to the tripwire check. Unrecorded files are now
   COMPARTMENT-CHANGED findings.
10. Labyrinth: deleting the state file made the check report
    all-clear (fail-open). A missing state file is now a
    STATE-MISSING finding and the CLI check exits 1.
11. Connwatch: one malformed target (no name, or not a dict at
    all) crashed the whole watch run. Malformed targets are now
    reported DOWN with the reason and the remaining targets are
    still probed.
12. Connwatch: a corrupt state file was silently treated as a
    fresh baseline, erasing change history. It now raises, and
    the CLI exits 2.
13. CLI exit codes: `match` exited 0 when packages were UNPARSED
    (not assessed), and `intake` exited 0 on WARN verdicts. Both
    now exit 1; exit 0 means every check actually passed.

## What was deliberately excluded, and why

Per the standing partial open-sourcing ruling and the Guardian
package spec (GUARDIAN-PACKAGE-SPEC-v1-DRAFT.md):

- No live configuration, thresholds, account identifiers, hostnames,
  state files, logs, seed data, or telemetry from the house estate.
  A grep of the finished tree for house names, business names,
  domains, and account shapes returns nothing.
- No component points at any path inside a dated run folder or any
  house directory. The ClamAV binary is resolved from the operator's
  own config or PATH, which removes the known defect pattern the
  spec flagged in the house SkillGate.
- The house DocScan and SkillScan engines were not copied. The
  intake gate here is a fresh, smaller structural scanner written
  for this project. The house money-movement watcher is not
  included at all: the spec rates it the least portable component
  (it needs a buyer-side payment adapter contract that does not
  exist yet), so v1 ships without it rather than with a stub.
- No real advisory data ships. The bundled feed is three fictional
  EXAMPLE advisories, labeled as such in the file itself.
- Nothing was published: no remote repo, no push, no listing, no
  post.

## Honest limits of v1

- The matcher reads a feed file in the documented format; it does
  not download feeds. A converter for public feed exports is future
  work.
- Signature-based malware detection exists only when the operator
  installs ClamAV. Without it, intake is structural checks only and
  says so in every verdict.
- The labyrinth detects modification, not reading, and is a
  containment and evidence pattern, not a barrier against a
  determined attacker. The docs say this plainly.
- Pre-release version suffixes are stripped before comparison (the
  documented v1 simplification in versioning.py): "2.0.0-alpha"
  compares equal to "2.0.0", so a range like "<2.0.0" will not flag
  a pre-release of 2.0.0. Full semver pre-release ordering is a v2
  candidate. The underscore suffix form ("1.2.3_rc1") does not
  parse and is reported UNPARSED, never safe.
- Duplicate keys in feed or inventory JSON follow standard parser
  semantics (last value wins). The loader validates ranges and
  required fields, not key uniqueness.
- The labyrinth state file is the trust anchor: it holds the
  canary tokens and every recorded hash. Deleting it is detected
  (STATE-MISSING), but an attacker who can rewrite it can bless a
  tampered decoy. Keep it private, as the init output warns.
- Connwatch compares the full probe result, so a detail-only
  change (for example HTTP 200 becoming HTTP 500, both UP) reports
  CHANGED. Two targets sharing one name share one state slot;
  give every target a unique name.
- Intake Layer A is magic-byte based: content with no known
  signature is invisible to it whatever extension it wears, and a
  plain single-file .gz (not a tar.gz) draws a "could not be
  listed" WARN because the tar reader cannot open it. Nested
  archive inspection is bounded (depth 3, 10 MB per member);
  members above the read bound are inspected by head and name
  only. Junk-prefixed (self-extracting style) zips are detected
  at the top level and, within the read bound, inside members.
  Since the rounds 2-5 addendum below: archive members are
  content-checked as well as name-checked; sweeps report special
  files (FIFOs, devices, dangling links) as WARN instead of
  opening them; a previously non-PASS file is re-reported while
  it remains in place; sweep state entries that record no verdict
  are never trusted for a skip; and the sweep never scans its
  own state file or its quarantined copies.
- The labyrinth planting functions confine their paths to the
  base directory, resolving symlinks: a decoy or compartment
  cannot be planted outside the labyrinth by a "../" name, an
  absolute path, or a symlink planted inside the base. The state
  file remains the trust anchor for what was planted.
- The feed and inventory loaders reject malformed shapes loudly
  (a feed object with no "advisories" key, a range that can never
  match such as ">=1.x", inventory entries missing name or
  version), and package names and ecosystems are matched with
  surrounding whitespace stripped.

## Adversarial rounds 2-5, 2026-12-03 (THREE-TEST RULE addendum)

After v1.0.0 shipped, the owner ordered the loop continued under
a standing rule: test, repair, test, repair, test — move on only
when a full round finds absolutely nothing. All rounds ran as
simulations against a replica of the tree; no live system was a
target. Full record:
~/workspace/your_files/agent-shield-launch/ADVERSARIAL-ROUNDS-2-3.md

- Round 2: 48 probes, 6 breached defect groups, 8 partial —
  never-matching wildcard-comparator ranges accepted, a feed
  missing its "advisories" key loading as empty, an inventory
  shape silently dropped, content-disguised nested archives,
  sweep silence about previously blocked files, labyrinth
  planting paths escaping the base. All fixed.
- Round 3: 29 probes, 4 breached, 1 partial — the sweep hung on
  a FIFO, a broken symlink killed the sweep, symlink-assisted
  labyrinth escape, junk-prefixed zips invisible, padded package
  names missing the feed. All fixed.
- Round 4: 17 probes, 1 breached group, 3 partial — the
  junk-prefix gap at member level, the connwatch synthetic-name
  collision, deeper state-shape validation, the sweep scanning
  its own state file. All fixed.
- Round 5: 26 probes, NOTHING FOUND. The loop closed per the rule.

Every defect was fixed in code and locked with a permanent
regression test. The local tree's suite is 93 tests, all passing.
These fixes are staged locally only: the published v1.0.0
release still contains the 63-test round-1 code, and
republishing is the owner's separate decision.

## Decisions the owner still owns

1. License confirmation: Apache-2.0 is in the tree and flagged in
   the README as pending the owner's final confirmation.
2. The name: Agent Shield is a working name in this build only.
3. Publishing: whether, where, and when this becomes a public
   repository. Nothing is public today.
4. Scope calls for v2, if any: a feed converter, the money-movement
   watcher behind an adapter contract, and document or skill
   scanning engines are all candidates the spec discusses; none
   were built here.
