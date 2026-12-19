"""Input normalisation (Owner: Developer 1).

Accepted inputs, all reduced to ONE Android APK before analysis:
  * .apk                          - analysed directly
  * .xapk / .apks / .apkm         - split-APK bundles: the base APK is analysed
  * .zip                          - any archive containing APKs (nested folders, nested bundles, 1 level deep)
  * a folder (browser folder pick) - the frontend lists the APK/bundle/zip files inside and uploads the chosen one

Archives are read with size/count limits (zip-bomb guard) and are never executed.
Not supported: .aab (Play upload format, protobuf manifest - must be converted with bundletool first).
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .config import settings

APK_EXT = (".apk",)
BUNDLE_EXT = (".xapk", ".apks", ".apkm")
ARCHIVE_EXT = (".zip",)
ACCEPTED_EXT = APK_EXT + BUNDLE_EXT + ARCHIVE_EXT
MAX_ENTRIES = 5000


class InputError(Exception):
    pass


@dataclass
class Ingested:
    apk_path: Path
    analysed_name: str
    input_kind: str      # apk | bundle | archive
    note: str = ""       # human-readable description of what was picked


def _is_apk_zip(zf: zipfile.ZipFile) -> bool:
    names = set(zf.namelist())
    return "AndroidManifest.xml" in names


def _uncompressed_ok(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise InputError(f"The archive has too many entries ({len(infos)}).")
    total = sum(i.file_size for i in infos)
    if total > settings.max_upload_bytes * 4:
        raise InputError("The archive expands to more than 4x the upload limit; refusing to extract (zip-bomb guard).")


def _candidates(zf: zipfile.ZipFile, depth: int = 0) -> list[tuple[str, bytes]]:
    """Return (path_in_archive, bytes) for every APK inside, searching nested bundles/zips once."""
    _uncompressed_ok(zf)
    found: list[tuple[str, bytes]] = []
    for info in zf.infolist():
        name = info.filename
        low = name.lower()
        if info.is_dir() or "__macosx/" in low:
            continue
        if low.endswith(APK_EXT):
            data = zf.read(info)
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as inner:
                    if _is_apk_zip(inner):
                        found.append((name, data))
            except zipfile.BadZipFile:
                continue
        elif depth == 0 and low.endswith(BUNDLE_EXT + ARCHIVE_EXT):
            try:
                with zipfile.ZipFile(io.BytesIO(zf.read(info))) as inner:
                    found += [(f"{name}/{n}", d) for n, d in _candidates(inner, depth + 1)]
            except zipfile.BadZipFile:
                continue
    return found


def _pick(cands: list[tuple[str, bytes]]) -> tuple[str, bytes]:
    """Split bundles: base.apk (or the one that is not a config.* split). Otherwise the largest APK."""
    def score(c):
        base = Path(c[0]).name.lower()
        return (base == "base.apk", not base.startswith(("config.", "split_")), len(c[1]))
    return max(cands, key=score)


def normalise(upload_path: Path, original_name: str) -> Ingested:
    low = original_name.lower()
    if low.endswith(".aab"):
        raise InputError("Android App Bundles (.aab) are a Play upload format and cannot be analysed directly. "
                         "Convert it with bundletool to an .apks/.apk first.")
    if not low.endswith(ACCEPTED_EXT):
        raise InputError("Unsupported file type. Upload an .apk, an .xapk/.apks/.apkm bundle, or a .zip containing APKs.")
    with open(upload_path, "rb") as fh:
        if fh.read(4) != b"PK\x03\x04":
            raise InputError("The file is not a ZIP/APK archive (missing PK header).")
    try:
        zf = zipfile.ZipFile(upload_path)
    except zipfile.BadZipFile as exc:
        raise InputError(f"The archive is corrupted: {exc}") from exc
    with zf:
        if _is_apk_zip(zf):  # it's an APK whatever its extension
            return Ingested(upload_path, original_name, "apk")
        cands = _candidates(zf)
    if not cands:
        if low.endswith(APK_EXT):
            raise InputError("The archive has no AndroidManifest.xml, so it is not an Android APK.")
        raise InputError("No Android APK was found inside this archive.")
    name, data = _pick(cands)
    out = upload_path.parent / "extracted.apk"
    out.write_bytes(data)
    kind = "bundle" if low.endswith(BUNDLE_EXT) or any(Path(n).name.lower().startswith(("config.", "split_")) for n, _ in cands) else "archive"
    others = len(cands) - 1
    if kind == "bundle":
        note = f"Split-APK bundle '{original_name}': analysed the base APK '{name}'" + (f" ({others} split/config APKs not analysed separately)." if others else ".")
    else:
        note = f"Archive '{original_name}': analysed '{name}'" + (f"; {others} other APK(s) in the archive were not analysed - upload them individually." if others else ".")
    return Ingested(out, Path(name).name, kind, note)
