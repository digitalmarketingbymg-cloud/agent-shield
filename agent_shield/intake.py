"""Intake gate: scan files before they are used.

Three layers, worse verdict governs:

  Layer A  structural checks (this module, standard library only):
           magic bytes versus extension, executable content hiding
           behind a harmless extension, archive member inspection
           without extraction (path traversal names in POSIX and
           Windows forms, symlink and link members, executable
           members, encrypted members, special file members,
           nested archives inspected recursively to a bounded
           depth, total expansion measured against the size cap),
           empty and oversize flags. The archive parser follows
           the detected content kind, so an archive renamed to a
           harmless extension is still opened, and archive members
           are content-checked as well as name-checked: executable
           bytes or archive bytes inside a member are found
           whatever the member is named.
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
file is a new arrival and is scanned again. Skipping is honest:
a file whose previous verdict was not PASS is reported again with
that verdict while it remains in place, and a state entry that
records no verdict is never trusted for a skip.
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
    # Tar magic ("ustar") lives at offset 257 in the header block.
    # Matching it at offset 0 misdetected plain text files that
    # happen to start with the word "ustar" (round-2 campaign,
    # D2-10).
    if head[257:262] == b"ustar":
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


_KIND_TO_ARCHIVE_EXT = {"zip": ".zip", "tar": ".tar", "gzip": ".tgz"}


def _content_findings(head, member_ext, label, data=None):
    """Magic-byte findings for one archive member's content.

    Returns (findings, content_kind). Member content was never
    inspected in v1's first build: an executable renamed to a
    harmless member name, or an archive renamed inside another
    archive, passed silently (round-2 campaign, D2-4 and D2-7).
    The same rules the top level lives by now apply to members.
    When the caller supplies the member's full bytes (bounded by
    the nested-read cap), a junk-prefixed zip member is detected
    too — the head alone starts with junk (round-4 campaign, D4-1).
    """
    findings = []
    kind = _detect_kind(head) if head else None
    if kind is None and data is not None and zipfile.is_zipfile(
            io.BytesIO(data)):
        kind = "zip"
    if kind in _EXECUTABLE_KINDS:
        allowed = _KIND_EXTENSIONS.get(kind, set())
        if member_ext not in allowed:
            findings.append(
                (BLOCK, "executable content ({0}) in archive member behind "
                        "extension '{1}': {2}".format(
                            kind, member_ext or "none", label)))
    return findings, kind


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
        # The Unix mode bits in external_attr say what the member is
        # regardless of which system created the archive; requiring
        # create_system == 3 let a Windows-origin symlink member
        # pass unflagged (round-2 campaign, D2-9).
        if stat.S_ISLNK(mode):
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
        content_archive = False
        if not name.endswith("/") and info.file_size > 0:
            data = None
            head = b""
            if info.file_size <= _MAX_NESTED_READ:
                try:
                    data = zf.read(info)
                    head = data[:512]
                except Exception:
                    data = None
            if data is None:
                try:
                    with zf.open(info) as fh:
                        head = fh.read(512)
                except Exception:
                    head = b""
            cfindings, ckind = _content_findings(head, member_ext, label, data)
            findings.extend(cfindings)
            if ckind in _KIND_TO_ARCHIVE_EXT and member_ext not in _ARCHIVE_EXTS:
                content_archive = True
                findings.append((WARN, "nested archive member "
                                       "(detected by content): " + label))
                if depth < _MAX_NEST_DEPTH and info.file_size <= _MAX_NESTED_READ:
                    try:
                        payload = data if data is not None else zf.read(info)
                        findings.extend(_archive_bytes_findings(
                            payload, _KIND_TO_ARCHIVE_EXT[ckind], max_bytes,
                            depth + 1, label + "!"))
                    except Exception:
                        findings.append((WARN, "nested archive could not be "
                                                "inspected: " + label))
        if member_ext in _ARCHIVE_EXTS and not content_archive:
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
        if member.isfifo() or member.isdev():
            # FIFO and device members are how a tar smuggles in a
            # node for the extracting process to create; they drew
            # no finding at all in the first build (round-2
            # campaign, D2-8).
            findings.append((WARN, "special file member in archive "
                                   "(fifo or device): " + label))
            continue
        content_archive = False
        if member.isfile() and member.size > 0:
            data = None
            head = b""
            try:
                fh = tf.extractfile(member)
                if fh is not None:
                    if member.size <= _MAX_NESTED_READ:
                        data = fh.read()
                        head = data[:512]
                    else:
                        head = fh.read(512)
            except Exception:
                data, head = None, b""
            cfindings, ckind = _content_findings(head, member_ext, label, data)
            findings.extend(cfindings)
            if ckind in _KIND_TO_ARCHIVE_EXT and member_ext not in _ARCHIVE_EXTS:
                content_archive = True
                findings.append((WARN, "nested archive member "
                                       "(detected by content): " + label))
                if depth < _MAX_NEST_DEPTH and member.size <= _MAX_NESTED_READ:
                    try:
                        if data is not None:
                            payload = data
                        else:
                            fh = tf.extractfile(member)
                            payload = fh.read() if fh is not None else b""
                        findings.extend(_archive_bytes_findings(
                            payload, _KIND_TO_ARCHIVE_EXT[ckind], max_bytes,
                            depth + 1, label + "!"))
                    except Exception:
                        findings.append((WARN, "nested archive could not be "
                                                "inspected: " + label))
        if member_ext in _ARCHIVE_EXTS and not content_archive:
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
    if kind is None and zipfile.is_zipfile(path):
        # A zip with junk prepended (self-extracting style) has no
        # signature at offset 0; it is still a readable zip and its
        # members still need inspecting (round-3 campaign, D3-4).
        kind = "zip"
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


def _not_regular_result(path):
    return {
        "path": str(path),
        "size": 0,
        "sha256": None,
        "verdict": WARN,
        "layers_run": [],
        "reasons": ["not a regular file (special file or dangling "
                    "link); not scanned"],
        "quarantined_as": None,
    }


def scan_file(path, quarantine_dir=None, clamscan_path=None,
              max_bytes=DEFAULT_MAX_BYTES):
    """Scan one file through every available layer. Returns a result dict."""
    if not os.path.isfile(path):
        # Opening a FIFO blocks until a writer appears; a device or
        # a dangling symlink fails or worse. A hostile or accidental
        # special file must never park or kill the gate (round-3
        # campaign, D3-1 and D3-2).
        return _not_regular_result(path)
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
    quarantine_abs = (os.path.abspath(quarantine_dir)
                      if quarantine_dir else None)
    if os.path.isdir(target):
        for root, dirs, names in os.walk(target):
            if quarantine_abs:
                # Quarantined copies are already handled; sweeping
                # them again re-reported every blocked file forever
                # (round-2 campaign, D2-11).
                dirs[:] = [d for d in dirs
                           if os.path.abspath(os.path.join(root, d))
                           != quarantine_abs]
            for name in sorted(names):
                files.append(os.path.join(root, name))
    else:
        files = [target]
    results = []
    skipped = 0
    state_abs = os.path.abspath(state_path) if state_path else None
    for path in files:
        if state_abs and os.path.abspath(path) == state_abs:
            # The sweep's own bookkeeping is not an arrival; a state
            # file inside the swept tree changed on every run and
            # was rescanned and re-reported forever (round-4
            # campaign, D4-4).
            continue
        if not os.path.isfile(path):
            # Special files and dangling links are reported, never
            # opened, and never allowed to stop the sweep
            # (round-3 campaign, D3-1 and D3-2).
            results.append(_not_regular_result(path))
            continue
        try:
            digest = sha256_of(path)
        except OSError as exc:
            results.append({
                "path": str(path),
                "size": 0,
                "sha256": None,
                "verdict": WARN,
                "layers_run": [],
                "reasons": ["could not be read: " + str(exc)],
                "quarantined_as": None,
            })
            continue
        prev = state.get(path, {})
        if prev.get("sha256") == digest and prev.get("verdict"):
            # Unchanged since its last scan. A previous non-PASS
            # verdict still stands and is reported again: a sweep
            # that goes quiet about a blocked file still sitting in
            # the directory fails open at the report level. A state
            # entry with no recorded verdict is not trusted for
            # skipping at all — the file is scanned as new
            # (round-2 campaign, D2-5).
            skipped += 1
            if prev["verdict"] != PASS:
                results.append({
                    "path": str(path),
                    "size": os.path.getsize(path),
                    "sha256": digest,
                    "verdict": prev["verdict"],
                    "layers_run": [],
                    "reasons": ["unchanged since its last scan, which "
                                "returned {0}; the file is still "
                                "present".format(prev["verdict"])],
                    "quarantined_as": None,
                    "previously_scanned": True,
                })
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
