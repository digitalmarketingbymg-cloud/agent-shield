"""Version parsing and range matching.

Supports the subset of range syntax used by common public advisory
feeds (OSV / GitHub Advisory style):

  "1.2.3"            exact version
  "<1.2.3"           less than
  "<=1.2.3"          less than or equal
  ">1.2.3", ">=1.2.3"
  ">=1.0.0,<1.2.3"   comma or space separated comparators, all must hold
  ">=1.0.0,<1.2.3 || >=2.0.0,<2.1.0"   double pipe separates alternatives
  "1.2.x" / "1.x"    wildcard prefix match
  "*"                any version

Pre-release and build suffixes (for example "1.2.3-beta.1" or
"1.2.3+build") are stripped before comparison. That is a deliberate
v1 simplification: a pre-release of version X compares equal to X.
Documented here so nobody mistakes it for full semver.
"""

from __future__ import annotations

import re

_VERSION_SPLIT = re.compile(r"[.\-_]")


def parse_version(text):
    """Parse a version string into a tuple of ints, or None if unparsable."""
    if text is None:
        return None
    core = str(text).strip()
    if not core:
        return None
    # Strip build metadata and pre-release suffixes (v1 simplification).
    core = core.split("+", 1)[0]
    core = core.split("-", 1)[0]
    if core[:1] in ("v", "V"):
        core = core[1:]
    parts = []
    for piece in _VERSION_SPLIT.split(core):
        if piece == "":
            continue
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    if not parts:
        return None
    return tuple(parts)


def _cmp(a, b):
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


_COMPARATOR = re.compile(r"^(<=|>=|<|>|=|==)?\s*(\S+)$")


def _wildcard_match(installed_text, pattern):
    """Handle patterns like 1.2.x or 1.x by component comparison.

    A wildcard in the final position matches the rest of the version.
    A wildcard in any other position matches exactly that one
    component; the components after it still have to match. (A probe
    in the 2026-12-03 test campaign found the earlier prefix version
    returned True at the first wildcard wherever it appeared, so
    "1.x.3" matched every 1.anything version.)
    """
    pat_parts = str(pattern).strip().split(".")
    inst = parse_version(installed_text)
    if inst is None:
        return False
    for i, piece in enumerate(pat_parts):
        if piece.lower() in ("x", "*"):
            if i == len(pat_parts) - 1:
                return True
            continue
        if not piece.isdigit():
            return False
        value = inst[i] if i < len(inst) else 0
        if value != int(piece):
            return False
    return len(inst) == len(pat_parts)


def _single_comparator_holds(installed, installed_text, token):
    token = token.strip()
    if not token:
        return True
    if token == "*":
        return True
    m = _COMPARATOR.match(token)
    if not m:
        return False
    op, target_text = m.group(1), m.group(2)
    if "x" in target_text.lower() or "*" in target_text:
        if op in (None, "=", "=="):
            return _wildcard_match(installed_text, target_text)
        return False
    target = parse_version(target_text)
    if target is None or installed is None:
        return False
    c = _cmp(installed, target)
    if op in (None, "=", "=="):
        return c == 0
    if op == "<":
        return c < 0
    if op == "<=":
        return c <= 0
    if op == ">":
        return c > 0
    if op == ">=":
        return c >= 0
    return False


def _merged_tokens(alternative):
    """Split one range alternative into comparator tokens.

    Re-joins comparator pairs split by whitespace, e.g. ">= 1.2.3".
    """
    tokens = [t for t in re.split(r"[,\s]+", alternative.strip()) if t]
    merged = []
    i = 0
    while i < len(tokens):
        if tokens[i] in ("<", "<=", ">", ">=", "=", "==") and i + 1 < len(tokens):
            merged.append(tokens[i] + tokens[i + 1])
            i += 2
        else:
            merged.append(tokens[i])
            i += 1
    return merged


def range_is_valid(range_spec):
    """True when range_spec is a usable spec in the documented syntax.

    Every alternative must hold at least one comparator, and every
    comparator target must parse as a version or be a well-formed
    wildcard pattern. The advisory loader uses this to fail closed on
    a malformed feed instead of letting an unparseable range quietly
    read as "not affected" (found by the 2026-12-03 test campaign).
    """
    if range_spec is None or str(range_spec).strip() == "":
        return False
    for alternative in str(range_spec).split("||"):
        merged = _merged_tokens(alternative)
        if not merged:
            return False
        for token in merged:
            if token == "*":
                continue
            m = _COMPARATOR.match(token)
            if not m:
                return False
            op, target_text = m.group(1), m.group(2)
            if "x" in target_text.lower() or "*" in target_text:
                # A wildcard pattern is only honored with no operator
                # or an equality operator; combined with <, <=, > or
                # >= the comparator can never match anything, so a
                # feed carrying one would silently read as "not
                # affected" for every version. Reject it here so the
                # loader fails closed (round-2 campaign, D2-1).
                if op in ("<", "<=", ">", ">="):
                    return False
                pieces = target_text.split(".")
                if not all(
                    p.isdigit() or p.lower() in ("x", "*") for p in pieces
                ):
                    return False
                continue
            if parse_version(target_text) is None:
                return False
    return True


def satisfies(version_text, range_spec):
    """True when version_text falls inside range_spec.

    Returns False when the version cannot be parsed; callers that need
    to distinguish "unparsable" from "not affected" should check
    parse_version themselves (the matcher does).
    """
    installed = parse_version(version_text)
    if installed is None:
        return False
    if range_spec is None or str(range_spec).strip() == "":
        return False
    for alternative in str(range_spec).split("||"):
        merged = _merged_tokens(alternative)
        if merged and all(
            _single_comparator_holds(installed, version_text, t) for t in merged
        ):
            return True
    return False
