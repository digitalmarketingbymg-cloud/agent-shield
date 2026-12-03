"""Match advisories against the inventory and issue verdicts.

Verdict language, used exactly:
  EXPOSED      an installed package version falls inside an advisory's
               affected range.
  NOT EXPOSED  the package is installed and no advisory in the feed
               covers the installed version.

A package whose version string cannot be parsed is reported as
UNPARSED, never silently counted as safe. A package that no advisory
names at all is counted in the summary as unlisted; the matcher only
claims NOT EXPOSED for packages the feed actually speaks about, so a
thin feed can never produce a falsely reassuring report.
"""

from __future__ import annotations

from . import versioning

EXPOSED = "EXPOSED"
NOT_EXPOSED = "NOT EXPOSED"
UNPARSED = "UNPARSED"


def match(inventory, advisories):
    """Return a report dict: findings, per-package verdicts, summary."""
    by_key = {}
    for adv in advisories:
        by_key.setdefault(adv.key(), []).append(adv)

    findings = []
    verdicts = []
    counts = {EXPOSED: 0, NOT_EXPOSED: 0, UNPARSED: 0, "unlisted": 0}

    for pkg in inventory.packages:
        candidates = by_key.get(pkg.key(), [])
        if not candidates:
            counts["unlisted"] += 1
            continue
        if versioning.parse_version(pkg.version) is None:
            counts[UNPARSED] += 1
            verdicts.append(
                {
                    "component": pkg.component,
                    "package": pkg.name,
                    "ecosystem": pkg.ecosystem,
                    "installed": pkg.version,
                    "verdict": UNPARSED,
                    "advisory": candidates[0].id,
                }
            )
            continue
        hit = None
        for adv in candidates:
            if versioning.satisfies(pkg.version, adv.affected):
                hit = adv
                break
        if hit is not None:
            counts[EXPOSED] += 1
            finding = {
                "component": pkg.component,
                "package": pkg.name,
                "ecosystem": pkg.ecosystem,
                "installed": pkg.version,
                "scope": pkg.scope,
                "verdict": EXPOSED,
                "advisory": hit.id,
                "severity": hit.severity,
                "title": hit.title,
                "fixed": hit.fixed,
            }
            findings.append(finding)
            verdicts.append(finding)
        else:
            counts[NOT_EXPOSED] += 1
            verdicts.append(
                {
                    "component": pkg.component,
                    "package": pkg.name,
                    "ecosystem": pkg.ecosystem,
                    "installed": pkg.version,
                    "verdict": NOT_EXPOSED,
                    "advisories_checked": [a.id for a in candidates],
                }
            )

    findings.sort(key=lambda f: (f["component"], f["package"]))
    return {
        "findings": findings,
        "verdicts": verdicts,
        "summary": {
            "packages_total": len(inventory.packages),
            "exposed": counts[EXPOSED],
            "not_exposed": counts[NOT_EXPOSED],
            "unparsed": counts[UNPARSED],
            "unlisted_in_feed": counts["unlisted"],
            "advisories_total": len(advisories),
        },
    }


def render_text(report):
    lines = []
    s = report["summary"]
    lines.append("Agent Shield advisory match report")
    lines.append(
        "packages: {packages_total}  exposed: {exposed}  "
        "not exposed: {not_exposed}  unparsed: {unparsed}  "
        "not named in feed: {unlisted_in_feed}".format(**s)
    )
    if report["findings"]:
        lines.append("")
        lines.append("EXPOSED findings:")
        for f in report["findings"]:
            fixed_note = "  fixed in: " + f["fixed"] if f["fixed"] else ""
            lines.append(
                "- [{0[severity]}] {0[component]} / {0[package]} {0[installed]} "
                "-> {0[advisory]}{1}".format(f, fixed_note)
            )
            if f["title"]:
                lines.append("    " + f["title"])
    else:
        lines.append("")
        lines.append("No EXPOSED findings.")
    if s["unparsed"]:
        lines.append("")
        lines.append(
            "Warning: {0} package version(s) could not be parsed and "
            "were NOT counted as safe.".format(s["unparsed"])
        )
    return "\n".join(lines) + "\n"
