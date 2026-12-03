"""Load a public-format advisory feed.

The feed is a JSON file in a documented, OSV-inspired shape. The
operator points Agent Shield at a feed file they obtained from a
public advisory source (for example an OSV export converted to this
shape, or a vendor advisory file). Agent Shield ships no feed data
of its own and phones nowhere.

Feed shape:

  {
    "advisories": [
      {
        "id": "GHSA-0000-0000-0000",
        "package": "lodash",
        "ecosystem": "npm",
        "affected": "<4.17.21",
        "fixed": "4.17.21",
        "severity": "high",
        "title": "Prototype pollution in lodash"
      }
    ]
  }

"affected" uses the range syntax documented in versioning.py.
"fixed" is optional and is reported, never enforced. An entry whose
"affected" range is missing or unparseable fails the whole load with
a ValueError: a malformed feed must be a loud error, never a quiet
all-clear.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import versioning


@dataclass
class Advisory:
    id: str
    package: str
    ecosystem: str
    affected: str
    fixed: str = ""
    severity: str = "unknown"
    title: str = ""

    def key(self):
        return (self.ecosystem.strip().lower(), self.package.strip().lower())


def load_advisories(path):
    """Load and normalize an advisory feed JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        # A feed object without the "advisories" key is a truncated
        # or mis-converted feed, not an empty one: loading it as
        # zero advisories would let a bad feed read as a quiet day
        # (round-2 campaign, D2-2). An explicit empty list is the
        # only way to say "this feed names nothing".
        if "advisories" not in data:
            raise ValueError(
                "advisory feed object must contain an 'advisories' list"
            )
        rows = data["advisories"]
    elif isinstance(data, list):
        rows = data
    else:
        raise ValueError("advisory feed must be a JSON object or list")
    if not isinstance(rows, list):
        raise ValueError("advisory feed 'advisories' must be a list")
    out = []
    for raw in rows:
        if not isinstance(raw, dict) or "id" not in raw or "package" not in raw:
            raise ValueError(
                "every advisory entry needs at least an 'id' and a 'package'"
            )
        adv = Advisory(
            id=str(raw["id"]),
            package=str(raw["package"]).strip(),
            ecosystem=str(raw.get("ecosystem", "")).strip(),
            affected=str(raw.get("affected", "")),
            fixed=str(raw.get("fixed", "")),
            severity=str(raw.get("severity", "unknown")),
            title=str(raw.get("title", "")),
        )
        # Fail closed on a malformed range: an affected range that
        # cannot be parsed would otherwise never match, and the
        # matcher would report the package NOT EXPOSED on the strength
        # of an advisory that says nothing usable. A bad feed is a
        # loud error, never a quiet all-clear (2026-12-03 campaign).
        if not versioning.range_is_valid(adv.affected):
            raise ValueError(
                "advisory {0} has an unusable affected range: {1!r}".format(
                    adv.id, adv.affected
                )
            )
        out.append(adv)
    return out
