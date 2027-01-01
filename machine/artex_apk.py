#!/usr/bin/env python3
"""Static APK surface lane — port of ARTEX artex-android-surface (core).

ARTEX's artex-android-surface reads an APK and emits a deterministic static
surface WITHOUT executing anything from the package and WITHOUT network. That
offline, no-exec discipline is the valuable part: a mobile hunt can enumerate
what an app exposes before deciding whether to dig. This module ports a
minimal, stdlib-only version: it reads AndroidManifest.xml's binary AXML
string pool to recover the package name, declared permissions, and component
class names — the triage surface — and never runs the app.

Honest scope: this is a heuristic static surface, not a full manifest decode.
It recovers strings from the AXML string pool and classifies them; it does not
reconstruct the full attribute graph. That is enough to answer "what does this
app ask for and what components exist" for triage, which is what a hunt needs
first. Anything a deeper decode would add is marked "not run", never guessed.

Ported discipline (compared against cmd/artex-android-surface + android/surface.go):
  * read-only: opens the APK, never executes package code, no network.
  * deterministic: same APK -> same JSON.
  * offline: works with no ARTEX, no panel, no credentials.
"""
import re
import struct
import sys
import zipfile
from pathlib import Path

_PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")
_PERM_RE = re.compile(r"^android\.permission\.[A-Z_]+$")
_CLASS_RE = re.compile(r"^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)*$")


def _read_string_pool(data):
    """Decode the AXML string pool; return the list of strings (best effort).

    A real AndroidManifest.xml starts with an XML file header (type 0x0003),
    then the string pool chunk (type 0x0001). Some files start directly with
    the pool. Handle both.

    String pool chunk layout: type(2) header_size(2) size(4) string_count(4)
    style_count(4) flags(4) strings_start(4) styles_start(4) then offsets.
    Strings are UTF-16 or UTF-8 depending on flags bit 0x100.
    """
    if len(data) < 20:
        return []
    # If the file starts with an XML header (0x0003), the string pool follows
    # the 8-byte header. The header_size field (often 16) is not the offset;
    # scan offset 8 first, fall back to 16.
    first_typ = struct.unpack_from("<H", data, 0)[0]
    off = 0
    if first_typ == 0x0003:  # RES_XML_TYPE file header
        off = 8
        if off + 2 <= len(data) and struct.unpack_from("<H", data, off)[0] != 0x0001:
            off = 16
    if off + 20 > len(data):
        return []
    (typ, hsize, size, count, _styles, flags, strings_start,
     _styles_start) = struct.unpack_from("<HHIIIIII", data, off)
    if typ != 0x0001:  # RES_STRING_POOL_TYPE
        return []
    if count == 0 or count > 1_000_000:
        return []
    utf16 = bool(flags & 0x0100)
    try:
        offsets = struct.unpack_from(f"<{count}I", data, off + 28)
    except struct.error:
        return []
    strings = []
    for o in offsets:
        pos = off + strings_start + o
        if pos >= len(data):
            strings.append("")
            continue
        try:
            if utf16:
                n = struct.unpack_from("<H", data, pos)[0]
                raw = data[pos + 2: pos + 2 + n * 2]
                strings.append(raw.decode("utf-16-le", "replace"))
            else:
                pos += 1  # skip char_count byte
                blen = data[pos]
                strings.append(data[pos + 1: pos + 1 + blen].decode("utf-8", "replace"))
        except Exception:
            strings.append("")
    return strings


def surface(apk_path):
    """Return the deterministic static surface for an APK, or a refusal."""
    p = Path(apk_path)
    if not p.exists():
        return {"ok": False, "reason": f"no such file: {apk_path}"}
    try:
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" not in names:
                return {"ok": False, "reason": "AndroidManifest.xml not present"}
            manifest = zf.read("AndroidManifest.xml")
    except zipfile.BadZipFile as e:
        return {"ok": False, "reason": f"not a readable APK/ZIP: {e}"}

    strings = _read_string_pool(manifest)
    pkg = next((s for s in strings if _PKG_RE.match(s)), "")
    perms = sorted({s for s in strings if _PERM_RE.match(s)})
    # component/class-like strings (dotted identifiers that look like classes)
    classes = sorted({s for s in strings
                      if _CLASS_RE.match(s) and "." in s
                      and not _PKG_RE.match(s) and not _PERM_RE.match(s)})
    return {
        "ok": True,
        "package": pkg,
        "permissions": perms,
        "classes": classes[:200],
        "manifest_bytes": len(manifest),
        "note": "heuristic static surface from AXML string pool; deeper "
                "attribute decode not run",
    }


def _build_axml_fixture(strings):
    """Build a minimal valid AXML blob: XML header + UTF-8 string pool.

    Only the string pool is real; the rest is filler, because the reader only
    needs the pool. This lets the self-test prove the decoder on a known set.
    """
    import struct as _s
    encoded = [s.encode("utf-8") for s in strings]
    # string data layout: each string is [char_count(1)][byte_len(1)][bytes]
    body = b""
    offsets = []
    for s, e in zip(strings, encoded, strict=True):
        offsets.append(len(body))
        body += bytes([len(s), len(e)]) + e
    strings_start = 28 + 4 * len(strings)  # header(28) + offsets
    total = strings_start + len(body)
    pool = _s.pack("<HHIIIIII", 0x0001, 28, total, len(strings), 0,
                   0, strings_start, 0)
    pool += _s.pack(f"<{len(strings)}I", *offsets)
    pool += body
    # XML file header: type 0x0003, header_size 16, size = 8 + len(pool)
    xml_hdr = _s.pack("<HHI", 0x0003, 16, 8 + len(pool))
    return xml_hdr + pool


def self_test():
    known = ["com.example.app", "android.permission.INTERNET",
             "android.permission.CAMERA", "com.example.app.MainActivity"]
    blob = _build_axml_fixture(known)
    got = _read_string_pool(blob)
    assert got == known, f"string pool mismatch: {got!r} != {known!r}"
    # surface() must refuse a non-APK cleanly, not crash
    tmp = Path("/tmp/_artex_apk_selftest.apk")
    tmp.write_bytes(b"not a zip")
    r = surface(str(tmp))
    assert not r["ok"], r
    tmp.unlink()
    print("artex_apk self-test ok")
    return 0


if __name__ == "__main__":
    sys.exit(self_test())
