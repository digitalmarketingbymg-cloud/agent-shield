#!/usr/bin/env python3
"""
House PR Reviewer — architecture-level, $0, deterministic (no LLM, no network).
Matt's target prompt, encoded as rules (2026-12-22):
  CHECK: business-logic correctness, SQL injection, unhandled edge cases,
         N+1 queries. Anything touching auth, payments, or data deletions
         is flagged.
  IGNORE: style (naming, formatting, line length, import order, comments).
  SEVERITY: critical = blocks merge/deploy. warning = informational only.

Usage:
  pr_review.py --diff <file.diff> [--json out.json] [--md out.md]
  pr_review.py --files <file.py> [<file2> ...]   # treats whole files as added
Exit code: 1 if any critical finding, else 0.
Input diff parsing: unified diff; only ADDED lines (+) are analysed, with
file/line context tracked from @@ hunks.
"""
import argparse, json, re, sys
from pathlib import Path

CRITICAL = "critical"
WARNING = "warning"

SENSITIVE_PATH = re.compile(r"(auth|login|session|token|password|credential|payment|billing|stripe|checkout|invoice|refund|delete|purge|admin)", re.I)
SQL_EXEC = re.compile(r"(\.execute\s*\(|\.executemany\s*\(|cursor\.|query\s*\(|raw\s*\(|text\s*\()", re.I)
SQL_KW = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b", re.I)

def finding(sev, rule, file, line, code, message):
    return {"severity": sev, "rule": rule, "file": file, "line": line,
            "code": code.strip()[:200], "message": message}

def analyse_added(entries):
    """entries: list of dicts {file, line, text}. Returns findings."""
    findings = []
    files_seen = {}
    for e in entries:
        files_seen.setdefault(e["file"], []).append(e)
    # Per-line rules
    in_loop_indent = {}  # file -> list of (indent, lineno) for loop starts
    loop_lines = set()   # (file, lineno) that are inside a loop body (heuristic)
    for fname, lines in files_seen.items():
        # loop tracking: a line more-indented than a preceding for/while line
        active_loops = []  # (indent, lineno)
        for e in lines:
            text = e["text"]
            stripped = text.lstrip()
            indent = len(text) - len(stripped)
            active_loops = [(i, n) for (i, n) in active_loops if indent > i or stripped == ""]
            is_loop_body = len(active_loops) > 0
            if re.match(r"(for\s+\w+.*:|while\s+.*:|forEach\s*\(|\.map\s*\()", stripped):
                active_loops.append((indent, e["line"]))
            t = text

            # --- CRITICAL: SQL built by string concatenation / interpolation ---
            # Exemption: interpolating a placeholder-builder variable (marks /
            # placeholders — a run of "?,?,?") is the parameterised pattern,
            # not injection. Any other interpolated/concatenated value flags.
            _interp = re.findall(r"\{(\w+)", t)
            _placeholder_only = bool(_interp) and all(v in ("marks", "placeholders", "qmarks", "params") for v in _interp)
            if (SQL_KW.search(t) or SQL_EXEC.search(t)) and not _placeholder_only:
                if (re.search(r"(%s|%d|\.format\s*\(|f[\"'])", t) and SQL_KW.search(t)) \
                   or (re.search(r"[\"']\s*\+|\+\s*[\"']|\+ *\w+ *\+", t) and (SQL_KW.search(t) or SQL_EXEC.search(t))) \
                   or (re.search(r"f[\"'][^\"']*\{[^}]+\}[^\"']*[\"']", t) and SQL_KW.search(t)) \
                   or re.search(r"`[^`]*\$\{[^}]+\}[^`]*`", t) and SQL_KW.search(t):
                    findings.append(finding(CRITICAL, "SQL_INJECTION_CONCAT", fname, e["line"], t,
                        "SQL statement built by string concatenation/interpolation. Use parameterised queries / bound parameters — user input can break out of the statement."))
                if re.search(r"executemany|\.execute\s*\(", t) and re.search(r"\+\s*\w|f[\"']", t):
                    # already covered above in most cases; dedupe by rule+line below
                    pass
            # --- CRITICAL: DELETE / DROP without WHERE ---
            if re.search(r"\b(DELETE\s+FROM|DROP\s+TABLE|TRUNCATE)\b", t, re.I) and not re.search(r"\bWHERE\b", t, re.I):
                findings.append(finding(CRITICAL, "UNBOUNDED_DELETE", fname, e["line"], t,
                    "Data deletion with no WHERE clause on the statement — unbounded delete/drop. Deletions are always flagged for human review."))
            if re.search(r"\.(delete|remove|destroy|bulk_delete|query\.delete)\s*\(", t) and not re.search(r"filter|where", t, re.I):
                findings.append(finding(CRITICAL, "DELETE_CALL_UNSCOPED", fname, e["line"], t,
                    "Delete call with no visible filter/scope on the line — verify it cannot delete beyond the intended rows. Deletions are always flagged."))
            # --- CRITICAL: shell / code injection ---
            if re.search(r"\b(eval|exec)\s*\(", t) and not re.search(r"re\.|exec_module", t):
                findings.append(finding(CRITICAL, "CODE_INJECTION_EVAL", fname, e["line"], t,
                    "eval/exec on a value — code injection surface if any part is user-controlled."))
            if re.search(r"os\.system\s*\(|subprocess\.[a-z]+\([^)]*shell\s*=\s*True|child_process\.exec\s*\(", t):
                findings.append(finding(CRITICAL, "SHELL_INJECTION", fname, e["line"], t,
                    "Shell execution (os.system / shell=True / exec string) — command-injection risk; use argument arrays and validate input."))
            # --- CRITICAL: hardcoded secret ---
            if re.search(r"(password|passwd|api[_-]?key|secret|token)\s*=\s*[\"'][^\"'\s]{6,}[\"']", t, re.I) \
               and not re.search(r"(os\.environ|getenv|process\.env|config|placeholder|example|test)", t, re.I):
                findings.append(finding(CRITICAL, "HARDCODED_SECRET", fname, e["line"], t,
                    "Hardcoded credential in source. Move to the vault / environment; rotate if real."))
            # --- CRITICAL: unsafe deserialisation ---
            if re.search(r"pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\)\s*$|yaml\.load\s*\(.*\)(?![^)]*Loader)", t) \
               or re.search(r"yaml\.load\s*\(", t) and "SafeLoader" not in t:
                findings.append(finding(CRITICAL, "UNSAFE_DESERIALISATION", fname, e["line"], t,
                    "Unsafe deserialisation (pickle / yaml.load without SafeLoader) — arbitrary code execution from untrusted data."))
            # --- CRITICAL: auth check removed / disabled ---
            if re.search(r"(verify\s*=\s*False|check_auth\s*=\s*False|auth_required\s*=\s*False|login_required.*#.*off|ssl.*verify.*[Ff]alse)", t):
                findings.append(finding(CRITICAL, "AUTH_OR_TLS_DISABLED", fname, e["line"], t,
                    "Authentication or TLS verification disabled in code. Auth-touching changes are always flagged."))
            # --- WARNING: N+1 — query inside a loop body ---
            if is_loop_body and (SQL_EXEC.search(t) or re.search(r"\.(find|find_one|get|filter|query|fetch|select)\s*\(", t)):
                findings.append(finding(WARNING, "N_PLUS_1_QUERY", fname, e["line"], t,
                    "Database query issued inside a loop — likely N+1. Batch/prefetch (IN query, join, or eager load) instead."))
            # --- WARNING: swallowed / unhandled errors ---
            if re.search(r"except\s*:\s*$|except\s+Exception\s*:\s*$|catch\s*\{\s*\}", t):
                # only warn if next added line is pass/empty — approximate: same-line or bare
                findings.append(finding(WARNING, "BROAD_EXCEPT", fname, e["line"], t,
                    "Broad/bare exception handler — check it does not swallow real failures silently (unhandled edge case risk)."))
            if re.search(r"except[^:]*:\s*pass\b|except[^:]*:\s*$", t) and "pass" in t:
                findings.append(finding(WARNING, "SWALLOWED_ERROR", fname, e["line"], t,
                    "Exception swallowed with pass — failures will be invisible. Log and handle, or re-raise."))
            # --- WARNING: network/db call with no timeout ---
            if re.search(r"requests\.(get|post|put|delete)\s*\(", t) and "timeout" not in t:
                findings.append(finding(WARNING, "NO_TIMEOUT", fname, e["line"], t,
                    "Outbound HTTP call with no timeout — can hang a worker indefinitely (edge case)."))
    # --- Sensitive-surface flag: any file touching auth / payments / deletions ---
    for fname in files_seen:
        if SENSITIVE_PATH.search(fname):
            findings.append(finding(CRITICAL, "SENSITIVE_SURFACE", fname, files_seen[fname][0]["line"],
                fname, "This change touches a sensitive surface (auth / payments / data deletion, by path). Per house rule it is flagged critical and needs explicit human review even if no other defect is found."))
    # Dedupe by (rule, file, line)
    seen, out = set(), []
    for f in findings:
        k = (f["rule"], f["file"], f["line"])
        if k not in seen:
            seen.add(k); out.append(f)
    return out

def parse_diff(text):
    entries, cur_file, cur_line = [], None, 0
    for raw in text.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:]
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            if cur_file:
                entries.append({"file": cur_file, "line": cur_line, "text": raw[1:]})
            cur_line += 1
        elif raw.startswith("-"):
            pass
        else:
            cur_line += 1
    return entries

def files_to_entries(paths):
    entries = []
    for p in paths:
        for i, line in enumerate(Path(p).read_text(errors="replace").splitlines(), 1):
            entries.append({"file": str(p), "line": i, "text": line})
    return entries

def render_md(result):
    lines = [f"# PR Review — verdict: **{result['verdict']}**",
             f"Critical: {result['counts']['critical']} · Warnings: {result['counts']['warning']}",
             "", "Style is intentionally not reviewed. Architecture only: business logic, injection, edge cases, N+1.", ""]
    if not result["findings"]:
        lines.append("No architecture findings.")
    for f in result["findings"]:
        icon = "⛔ CRITICAL" if f["severity"] == CRITICAL else "⚠️ warning"
        lines.append(f"- {icon} `{f['rule']}` — {f['file']}:{f['line']}")
        lines.append(f"  > `{f['code']}`")
        lines.append(f"  {f['message']}")
    if result["verdict"] == "BLOCKED":
        lines += ["", "**Gate: BLOCKED — a critical finding must be fixed, or a human must record an explicit override.**"]
    else:
        lines += ["", "**Gate: PASS — warnings (if any) are informational; the human keeps the final call.**"]
    return "\n".join(lines) + "\n"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--diff"); ap.add_argument("--files", nargs="*")
    ap.add_argument("--json", dest="json_out"); ap.add_argument("--md", dest="md_out")
    a = ap.parse_args()
    if a.diff:
        entries = parse_diff(Path(a.diff).read_text(errors="replace"))
    elif a.files:
        entries = files_to_entries(a.files)
    else:
        ap.error("give --diff or --files")
    findings = analyse_added(entries)
    crit = sum(1 for f in findings if f["severity"] == CRITICAL)
    warn = sum(1 for f in findings if f["severity"] == WARNING)
    result = {"verdict": "BLOCKED" if crit else "PASS",
              "counts": {"critical": crit, "warning": warn}, "findings": findings}
    if a.json_out: Path(a.json_out).write_text(json.dumps(result, indent=2))
    if a.md_out: Path(a.md_out).write_text(render_md(result))
    print(render_md(result))
    return 1 if crit else 0

if __name__ == "__main__":
    sys.exit(main())
