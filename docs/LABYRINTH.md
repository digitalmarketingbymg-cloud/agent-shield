# The Labyrinth Pattern

A containment pattern for a small operator's estate, built from three
ideas: keep valuable things in sealed compartments, scatter decoys
where a wanderer would look first, and let canary tripwires tell you
when something touched what it should never have touched.

The labyrinth does not keep a determined attacker out. Nothing in
this document claims that. What it does:

- It slows a wanderer down. Every compartment is a door that has to
  be noticed, opened, and explained.
- It makes touching things visible. A decoy has exactly one job: be
  the thing that gets disturbed first, and prove it.
- It produces evidence. Hashes and manifests turn "I think someone
  was in here" into a list of what changed and when the check ran.

## The three mechanisms

### Sealed compartments

A compartment is a directory with owner-only permissions (0700) and
a manifest: a recorded hash of every file inside, taken at seal
time. The checker re-hashes and compares. Any difference is a
finding.

Rules that make compartments work:

- One purpose per compartment. A compartment that holds everything
  seals nothing.
- Seal after every deliberate change, and treat an unsealed change
  as a finding, not an inconvenience.
- A compartment is not encryption. It proves tampering and slows
  wandering. If the content needs confidentiality, encrypt it with
  a real tool as well.

### Decoys

A decoy is a plausible file or folder containing nothing of value:
a draft document, a notes file, an example config with placeholder
values. Decoys live where real assets live, named the way real
assets are named, because a decoy in an obviously fake place decoys
no one.

Rules:

- Decoys never contain real data, real credentials, or real
  identifiers. A decoy that leaks something real is a breach with
  extra steps.
- Decoys are never wired to anything live. No real service reads
  them, no real job depends on them.
- A decoy nobody checks is litter. The tripwire check is part of
  the pattern, not an optional extra.

### Canary tripwires

Each decoy carries a unique random token, planted at creation and
recorded in a state file the operator keeps private. The token
works two ways:

- If the token string ever appears somewhere it should not (a
  search index, a paste site, another machine), something carried
  it out. The token names which decoy it came from.
- The tripwire check compares decoy content hashes and modification
  times against the planted record. A changed decoy is a tripped
  wire.

Honest limits: the check detects modification reliably. It does not
reliably detect reading, because access times are unreliable on
modern systems (noatime and relatime mounts). A quiet check means
"nothing was changed", never "nobody looked".

## What the labyrinth never does

- No counterattack. The pattern detects and contains; it does not
  strike back, track a visitor off the operator's own systems, or
  booby-trap a decoy to harm whoever opens it.
- No deception of the operator. Findings say exactly what changed
  and what the check cannot tell.
- No silent failures. If the state file is missing or unreadable,
  the check says so and exits non-zero. A labyrinth that cannot be
  checked is reported as broken, not as quiet.

## Running it

    python -m agent_shield --config config.json labyrinth init
    python -m agent_shield --config config.json labyrinth check

Init plants a starter compartment and two decoys under the
configured labyrinth_dir. Check verifies every compartment manifest
and every decoy, and exits 1 when anything has changed. Run check
on a schedule you actually keep; a weekly check that runs beats a
daily check that gets ignored.
