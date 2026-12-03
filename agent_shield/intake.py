"""Intake gate: scan files before they are used.

Three layers, worse verdict governs:

  Layer A  structural checks (this module, standard library only):
           magic bytes versus extension, executable content hiding
           behind a harmless extension, archive member inspection
           without extraction (path traversal names in POSIX and
           Windows forms, symlink and link members, executable
           members, encrypted members, nested archives inspected
           recursively to a bounded depth, total expansion measured
           against the size cap), empty and oversize flags. The
           archive parser follows the detected content kind, so an
           archive renamed to a harmless extension is still opened.
  Layer B  ClamAV, when a clamscan binary is available: Agent Shield
           shells out to the operator's own local ClamAV. Files are
           scanned locally and never uploaded anywhere. When ClamAV
           is absent or errors, the layer reports UNAVAILABLE and no
           file can earn a PASS from silence: the strongest verdict
           without Layer B is WARN (structural checks only).
  Layer C  verdict and quarantine: a BLOCK file is copied into the
           quarantine directory as <name>.<sha8>.blocked. The
           original is never moved and never deleted.

Verdicts: PASS, WARN, BLOCK. PASS means "no findings from the
checks that ran", scoped to the layers that actually ran, which are
named in every result. It never means "proven safe".

A hash-keyed state file makes directory sweeps scan-once: an
unchanged file (same SHA-256) is skipped and counted, a changed
file is a new arrival and is scanned again.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile

PASS = "PASS"
WARN = "WARN"
BLOCK = "BLOCK"
_RANK = {PASS: 0, WARN: 1, BLOCK: 2}

# Magic-byte signatures: (prefix bytes, kind). Only kinds whose
# mismatch with a claimed extension is meaningful are listed.
_SIGNATURES = [
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xfe\xed\xfa", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
]

_KIND_EXTENSIONS = {
    "pdf": {".pdf"},
    "png": {".png"},
    "jpeg": {".jpg", ".jpeg"},
    "gif": {".gif"},
    "zip": {".zip", ".jar", ".war", ".docx", ".xlsx", ".pptx", ".odt", ".epub"},
    "gzip": {".gz", ".tgz"},
    "elf": {"", ".elf", ".so", ".bin"},
    "pe": {".exe", ".dll", ".scr", ".com", ".msi"},
    "macho": {"", ".dylib"},
    "tar": {".tar"},
}

_EXECUTABLE_KINDS = {"elf", "pe", "macho"}
_EXECUTABLE_MEMBER_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1",
    ".sh", ".bash", ".jar", ".elf", ".so", ".dylib",
}
_ARCHIVE_EXTS = {".zip", ".jar", ".war", ".tar", ".tgz", ".gz", ".docx",
                 ".xlsx", ".pptx", ".odt", ".epub"}

DEFAULT_MAX_BYTES = 25 * 1024 * 1024


def _detect_kind(head):
    for prefix, kind in _SIGNATURES:
        if head.startswith(prefix):
            return kind
    if head.startswith(b"ustar") or head[257:262] == b"ustar":
        return "tar"
    return None


_ZIP_EXTS = {".zip", ".jar", ".war", ".docx", ".xlsx", ".pptx",
             ".odt", ".epub"}
_TAR_EXTS = {".tar", ".tgz", ".gz"}

# Nested archives are inspected recursively, but only this deep and
# only when the nested member is small enough to read into memory.
# Anything past the bounds is still flagged as a nested archive; it
# is just not opened. The bounds keep a hostile archive from turning
# the inspection itself into a decompression attack.
_MAX_NEST_DEPTH = 3
_MAX_NESTED_READ = 10 * 1024 * 1024


def _member_escapes(name):
    """True when an archive member name (or link target) points outside.

    Covers POSIX absolute paths, ".." components with either
    separator, backslash traversal, and Windows drive-letter paths.
    The 2026-12-03 test campaign found the earlier check split only
    on "/", so "..\\escape.txt" and "C:\\evil" names passed silently.
    """
    if not name:
        return False
    if name.startswith("/") or name.startswith("\\"):
        return True
    if re.match(r"^[A-Za-z]:", name):
        return True
    return ".." in re.split(r"[/\\]+", name)


def _expansion_finding(total, max_bytes, prefix=""):
    if total > max_bytes:
        return [(WARN, "archive members expand to {0} bytes, beyond the "
                       "scan size cap ({1} bytes): {2}".format(
                           total, max_bytes, prefix or "top level"))]
    return []


def _zip_findings(zf, max_bytes, depth=0, prefix=""):
    findings = []
    total = 0
    for info in zf.infolist():
        name = info.filename
        total += info.file_size
        member_ext = os.path.splitext(name)[1].lower()
        label = prefix + name
        if _member_escapes(name):
            findings.append((BLOCK, "archive member path escapes the archive: " + label))
        mode = info.external_attr >> 16
        if info.create_system == 3 and stat.S_ISLNK(mode):
            try:
                target = zf.read(info).decode("utf-8", "replace").strip()
            except Exception:
                target = ""
            if target and _member_escapes(target):
                findings.append((BLOCK, "symlink member points outside the archive: "
                                        + label + " -> " + target))
            else:
                findings.append((WARN, "symlink member in archive: " + label))
            continue
        if member_ext in _ARCHIVE_EXTS:
            findings.append((WARN, "nested archive member: " + label))
            if depth < _MAX_NEST_DEPTH and info.file_size <= _MAX_NESTED_READ:
                try:
                    data = zf.read(info)
                    findings.extend(_archive_bytes_findings(
                        data, member_ext, max_bytes, depth + 1, label + "!"))
                except Exception:
                    findings.append((WARN, "nested archive could not be inspected: " + label))
        if member_ext in _EXECUTABLE_MEMBER_EXTS:
            findings.append((WARN, "executable member in archive: " + label))
        if info.flag_bits & 0x1:
            findings.append((WARN, "encrypted archive member: " + label))
    findings.extend(_expansion_finding(total, max_bytes, prefix))
    return findings


def _tar_findings(tf, max_bytes, depth=0, prefix=""):
    findings = []
    total = 0
    for member in tf.getmembers():
        name = member.name
        total += max(member.size, 0)
        member_ext = os.path.splitext(name)[1].lower()
        label = prefix + name
        if _member_escapes(name):
            findings.append((BLOCK, "archive member path escapes the archive: " + label))
        if member.issym() or member.islnk():
            target = member.linkname or ""
            if target and _member_escapes(target):
                findings.append((BLOCK, "link member points outside the archive: "
                                        + label + " -> " + target))
            else:
                findings.append((WARN, "link member in archive: " + label))
            continue
        if member_ext in _ARCHIVE_EXTS:
            findings.append((WARN, "nested archive member: " + label))
            if depth < _MAX_NEST_DEPTH and 0 < member.size <= _MAX_NESTED_READ:
                try:
                    fh = tf.extractfile(member)
                    data = fh.read() if fh is not None else b""
                    findings.extend(_archive_bytes_findings(
                        data, member_ext, max_bytes, depth + 1, label + "!"))
                except Exception:
                    findings.append((WARN, "nested archive could not be inspected: " + label))
        if member_ext in _EXECUTABLE_MEMBER_EXTS:
            findings.append((WARN, "executable member in archive: " + label))
    findings.extend(_expansion_finding(total, max_bytes, prefix))
    return findings


def _archive_bytes_findings(data, ext, max_bytes, depth, prefix):
    """Inspect an archive held in memory (a nested member)."""
    if ext in _ZIP_EXTS:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return _zip_findings(zf, max_bytes, depth, prefix)
    if ext in _TAR_EXTS:
        mode = "r:gz" if ext in (".tgz", ".gz") else "r:"
        with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
            return _tar_findings(tf, max_bytes, depth, prefix)
    return []


def _archive_findings(path, ext, kind=None, max_bytes=DEFAULT_MAX_BYTES):
    """Inspect archive members without extracting anything to disk.

    The parser is chosen from the detected content kind first and the
    extension second, so an archive renamed to a harmless extension
    still has its members inspected (2026-12-03 campaign: a zip
    renamed .pdf previously skipped member inspection entirely).
    """
    findings = []
    try:
        if kind == "zip" or (kind is None and ext in _ZIP_EXTS):
            with zipfile.ZipFile(path) as zf:
                findings.extend(_zip_findings(zf, max_bytes))
        elif kind in ("tar", "gzip") or ext in _TAR_EXTS:
            mode = "r:gz" if (ext in (".tgz", ".gz") or kind == "gzip") else "r:"
            with tarfile.open(path, mode) as tf:
                findings.extend(_tar_findings(tf, max_bytes))
    except Exception as exc:  # unreadable archive is itself a finding
        findings.append((WARN, "archive could not be listed: " + str(exc)))
    return findings


def structural_scan(path, max_bytes=DEFAULT_MAX_BYTES):
    """Return (findings, size) where findings is a list of (verdict, reason)."""
    findings = []
    size = os.path.getsize(path)
    ext = os.path.splitext(path)[1].lower()
    if size == 0:
        findings.append((WARN, "file is empty"))
        return findings, size
    if size > max_bytes:
        findings.append((WARN, "file exceeds the scan size cap ({0} bytes)".format(max_bytes)))
    with open(path, "rb") as fh:
        head = fh.read(512)
    kind = _detect_kind(head)
    if kind is not None:
        allowed = _KIND_EXTENSIONS.get(kind, set())
        if ext not in allowed:
            if kind in _EXECUTABLE_KINDS:
                findings.append((BLOCK, "executable content ({0}) behind extension '{1}'".format(kind, ext or "none")))
            else:
                findings.append((WARN, "content looks like {0} but extension is '{1}'".format(kind, ext or "none")))
    if kind in ("zip", "tar", "gzip") or ext in _ARCHIVE_EXTS:
        findings.extend(_archive_findings(path, ext, kind, max_bytes))
    return findings, size


def find_clamscan(config_path=None):
    """Locate a clamscan binary: explicit path first, then PATH."""
    if config_path:
        return config_path if os.path.isfile(config_path) else None
    return shutil.which("clamscan")


def clamav_scan(path, clamscan_path, timeout=120):
    """Run local ClamAV. Returns (status, detail).

    status is one of: CLEAN, FOUND, UNAVAILABLE.
    """
    try:
        proc = subprocess.run(
            [clamscan_path, "--no-summary", "--stdout", path],
            capture_output=True, text=True, timeout=timeout,
        )
    except Exception as exc:
        return "UNAVAILABLE", "clamscan could not run: " + str(exc)
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode == 1 or "FOUND" in out:
        detail = out.strip().splitlines()[0] if out.strip() else "signature match"
        return "FOUND", detail
    if proc.returncode == 0:
        return "CLEAN", "no signature match"
    return "UNAVAILABLE", "clamscan exited {0}: {1}".format(proc.returncode, out.strip()[:200])


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _worse(a, b):
    return a if _RANK[a] >= _RANK[b] else b


def scan_file(path, quarantine_dir=None, clamscan_path=None,
              max_bytes=DEFAULT_MAX_BYTES):
    """Scan one file through every available layer. Returns a result dict."""
    findings, size = structural_scan(path, max_bytes=max_bytes)
    verdict = PASS
    reasons = []
    for level, reason in findings:
        verdict = _worse(verdict, level)
        reasons.append(reason)
    layers = ["structural"]
    av_status, av_detail = "UNAVAILABLE", "clamscan not found on PATH"
    if clamscan_path:
        av_status, av_detail = clamav_scan(path, clamscan_path)
        layers.append("clamav")
    if av_status == "FOUND":
        verdict = BLOCK
        reasons.append("ClamAV signature match: " + av_detail)
    elif av_status == "UNAVAILABLE":
        # Silence is not a pass. Without the AV layer the ceiling is WARN.
        if verdict == PASS:
            verdict = WARN
        reasons.append("antivirus layer unavailable: " + av_detail)
    digest = sha256_of(path)
    result = {
        "path": str(path),
        "size": size,
        "sha256": digest,
        "verdict": verdict,
        "layers_run": layers,
        "reasons": reasons,
        "quarantined_as": None,
    }
    if verdict == BLOCK and quarantine_dir:
        os.makedirs(quarantine_dir, exist_ok=True)
        base = os.path.basename(str(path))
        dest = os.path.join(quarantine_dir, "{0}.{1}.blocked".format(base, digest[:8]))
        shutil.copy2(path, dest)
        result["quarantined_as"] = dest
    return result


def load_state(state_path):
    if state_path and os.path.isfile(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}


def save_state(state_path, state):
    if not state_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(state_path)), exist_ok=True)
    tmp = state_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, state_path)


def scan_path(target, quarantine_dir=None, clamscan_path=None,
              max_bytes=DEFAULT_MAX_BYTES, state_path=None):
    """Scan a file or a directory tree. Returns (results, skipped_count).

    With a state file, unchanged files (same SHA-256 as last scan) are
    skipped and counted; changed files are scanned as new arrivals.
    """
    state = load_state(state_path)
    files = []
    if os.path.isdir(target):
        for root, _dirs, names in os.walk(target):
            for name in sorted(names):
                files.append(os.path.join(root, name))
    else:
        files = [target]
    results = []
    skipped = 0
    for path in files:
        digest = sha256_of(path)
        if state.get(path, {}).get("sha256") == digest:
            skipped += 1
            continue
        result = scan_file(path, quarantine_dir=quarantine_dir,
                           clamscan_path=clamscan_path, max_bytes=max_bytes)
        results.append(result)
        state[path] = {"sha256": digest, "verdict": result["verdict"]}
    save_state(state_path, state)
    return results, skipped


def render_text(results, skipped=0):
    lines = ["Agent Shield intake report"]
    counts = {PASS: 0, WARN: 0, BLOCK: 0}
    for r in results:
        counts[r["verdict"]] += 1
    lines.append(
        "scanned: {0}  PASS: {1}  WARN: {2}  BLOCK: {3}  skipped (unchanged): {4}".format(
            len(results), counts[PASS], counts[WARN], counts[BLOCK], skipped))
    for r in results:
        if r["verdict"] == PASS:
            continue
        lines.append("")
        lines.append("{0}: {1}".format(r["verdict"], r["path"]))
        for reason in r["reasons"]:
            lines.append("  - " + reason)
        if r["quarantined_as"]:
            lines.append("  quarantined copy: " + r["quarantined_as"])
    if not results:
        lines.append("Nothing new to scan; every file was unchanged "
                     "since its last scan.")
    elif all(r["verdict"] == PASS for r in results):
        lines.append("All scanned files passed the checks that ran.")
    return "\n".join(lines) + "\n"
