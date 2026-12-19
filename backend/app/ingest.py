"""Input normalisation (Owner: Developer 1).

Every upload is reduced to ONE file to analyse, and routed either to the Android APK engine or to the
generic file engine (app/filescan.py):
  * .apk (or any ZIP with AndroidManifest.xml)  -> APK engine
  * .xapk / .apks / .apkm                         -> base APK -> APK engine
  * .zip                                          -> an APK inside if there is one, otherwise the most relevant file
                                                     (executable > script > document > other) -> generic engine.
                                                     Password-protected ZIPs (ZipCrypto/AES, e.g. MalwareBazaar) are
                                                     opened with the user's password or the convention password "infected".
  * anything else (ELF, EXE/DLL, scripts, PDF, Office, JAR, text, unknown binaries...) -> generic engine
  * folders: the browser lists the files and uploads the chosen one

Everything happens in memory: the upload and anything decrypted from an archive are never written to disk (so host
antivirus cannot quarantine a sample mid-analysis), with size/count limits as a zip-bomb guard. Nothing is ever executed.
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import pyzipper

from .config import settings
from .filescan import detect

APK_EXT = (".apk",)
BUNDLE_EXT = (".xapk", ".apks", ".apkm")
CONTAINER_EXT = (".zip",) + BUNDLE_EXT
MAX_ENTRIES = 5000
DEFAULT_PASSWORDS = (b"infected",)  # MalwareBazaar / malware-sharing convention
PRIORITY = {"pe": 9, "elf": 9, "macho": 8, "script": 8, "dex": 7, "java_archive": 7, "office": 7, "pdf": 6, "java_class": 5,
            "archive": 4, "binary": 3, "text": 2}


class InputError(Exception):
    pass


@dataclass
class Ingested:
    data: bytes              # the bytes to analyse (the upload itself, or the chosen file from inside an archive)
    analysed_name: str
    input_kind: str          # apk | bundle | archive | file
    is_apk: bool
    note: str = ""


@dataclass
class _Scan:
    passwords: list[bytes]
    apks: list[tuple[str, bytes]] = field(default_factory=list)
    best: Optional[tuple[tuple[int, int], str, bytes, str]] = None   # (rank, name, data, label)
    listed: list[str] = field(default_factory=list)                  # "name (type)"
    locked: list[str] = field(default_factory=list)
    used_password: bool = False


def _check_limits(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise InputError(f"The archive has too many entries ({len(infos)}).")
    if sum(i.file_size for i in infos) > settings.max_upload_bytes * 4:  # declared sizes; everything stays in memory
        raise InputError("The archive expands to more than 4x the upload limit; refusing to extract (zip-bomb guard).")


def _read(zf: pyzipper.AESZipFile, info: zipfile.ZipInfo, scan: _Scan) -> Optional[bytes]:
    if not info.flag_bits & 0x1:
        return zf.read(info)
    for pwd in scan.passwords:
        try:
            data = zf.read(info, pwd=pwd)
            scan.used_password = True
            return data
        except RuntimeError:  # bad password
            continue
    scan.locked.append(info.filename)
    return None


def _scan(zf: pyzipper.AESZipFile, scan: _Scan, prefix: str = "", depth: int = 0) -> None:
    _check_limits(zf)
    for info in zf.infolist():
        name = prefix + info.filename
        low = info.filename.lower()
        if info.is_dir() or "__macosx/" in low:
            continue
        data = _read(zf, info, scan)
        if data is None:
            continue
        if data[:4] == b"PK\x03\x04":
            try:
                with pyzipper.AESZipFile(io.BytesIO(data)) as inner:
                    if "AndroidManifest.xml" in inner.namelist():
                        scan.apks.append((name, data))
                        scan.listed.append(f"{name} (Android APK)")
                        continue
                    if depth == 0 and low.endswith(CONTAINER_EXT):
                        _scan(inner, scan, prefix=name + "/", depth=1)
                        continue
            except zipfile.BadZipFile:
                pass
        artifact, label = detect(data, name)
        scan.listed.append(f"{name} ({label})")
        rank = (PRIORITY.get(artifact, 1), len(data))
        if scan.best is None or rank > scan.best[0]:
            scan.best = (rank, name, data, label)


def _pick_apk(cands: list[tuple[str, bytes]]) -> tuple[str, bytes]:
    """Split bundles: base.apk (or the one that is not a config.* split). Otherwise the largest APK."""
    def score(c):
        base = Path(c[0]).name.lower()
        return (base == "base.apk", not base.startswith(("config.", "split_")), len(c[1]))
    return max(cands, key=score)


def normalise(raw: bytes, original_name: str, password: str = "") -> Ingested:
    low = original_name.lower()
    if raw[:4] != b"PK\x03\x04":
        label = detect(raw[:8192], original_name)[1]
        note = (f"Named '.apk' but it is not an Android package; analysed as {label}." if low.endswith(APK_EXT) else "")
        return Ingested(raw, original_name, "file", False, note)

    passwords = ([password.encode()] if password else []) + [p for p in DEFAULT_PASSWORDS if p != password.encode()]
    scan = _Scan(passwords=passwords)
    try:
        with pyzipper.AESZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" in names:  # it's an APK whatever its extension
                return Ingested(raw, original_name, "apk", True)
            if not low.endswith(CONTAINER_EXT):
                # ZIP-based documents/archives (.docx, .xlsx, .jar, .aab, broken .apk...) are analysed as themselves
                note = ""
                if low.endswith(APK_EXT):
                    note = "Named '.apk' but the archive has no AndroidManifest.xml, so it is not an Android APK; analysed as a generic archive."
                elif low.endswith(".aab"):
                    note = "Android App Bundle (.aab): analysed as an archive. For the full Android analysis convert it with bundletool to .apks."
                return Ingested(raw, original_name, "file", False, note)
            _scan(zf, scan)
    except zipfile.BadZipFile:
        return Ingested(raw, original_name, "file", False, "The file looks like a ZIP but could not be opened; analysed as raw data.")
    except NotImplementedError as exc:
        raise InputError(f"The archive uses an unsupported compression method: {exc}") from exc

    lock = " (password-protected archive, opened)" if scan.used_password else ""
    if scan.apks:
        name, data = _pick_apk(scan.apks)
        bundle = low.endswith(BUNDLE_EXT) or any(Path(n).name.lower().startswith(("config.", "split_")) for n, _ in scan.apks)
        others = len(scan.listed) - 1
        if bundle:
            note = f"Split-APK bundle '{original_name}'{lock}: analysed the base APK '{name}'" + (f" ({len(scan.apks) - 1} split/config APKs not analysed separately)." if len(scan.apks) > 1 else ".")
        else:
            note = f"Archive '{original_name}'{lock}: analysed '{name}'" + (f"; {others} other file(s) in the archive were not analysed - upload them individually." if others else ".")
        return Ingested(data, Path(name).name, "bundle" if bundle else "archive", True, note)

    if scan.best is None:
        if scan.locked:
            raise InputError("The archive is password-protected and the password did not work"
                             + (" (tried 'infected')" if not password else "") + ". Enter the archive password and try again.")
        return Ingested(raw, original_name, "file", False, "The archive has no files inside; analysed as an archive.")

    _rank, name, data, label = scan.best
    others = [x for x in scan.listed if not x.startswith(name + " (")]
    note = f"Archive '{original_name}'{lock}: no Android app inside; analysed '{name}' ({label})"
    note += (f". Other files not analysed: {'; '.join(others[:3])}{' …' if len(others) > 3 else ''} - upload them individually." if others else ".")
    if scan.locked:
        note += f" {len(scan.locked)} encrypted file(s) could not be opened with the given password."
    return Ingested(data, Path(name).name, "archive", False, note)
