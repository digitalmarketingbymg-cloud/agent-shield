"""Agent Shield: a small, local, agent-friendly security toolkit.

Modules:
  inventory   load a user-supplied software inventory (JSON)
  versioning  version parsing and range matching
  advisories  load a public-format advisory feed (JSON)
  matcher     match advisories against the inventory, EXPOSED verdicts
  intake      intake gate: structural checks plus ClamAV when present
  connwatch   connection watch: reachability probes against a baseline
  labyrinth   containment pattern: sealed compartments, decoys, canaries

Everything runs locally with the Python standard library only.
No file or datum leaves the machine unless the operator configures
a feed download themselves.
"""

__version__ = "0.1.0"
