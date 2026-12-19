"""Input normalisation (Owner: Developer 1).

Accepted inputs, all reduced to ONE Android APK before analysis:
  * .apk                          - analysed directly
  * .xapk / .apks / .apkm         - split-APK bundles: the base APK is analysed
  * .zip                          - any archive containing APKs (nested folders, nested bundles, 1 level deep),
                                    including password-protected ZIPs (ZipCrypto or AES, as used by MalwareBazaar).
                                    The malware-sharing convention password "infected" is tried automatically.
  * a folder (browser folder pick) - the frontend lists the APK/bundle/zip files inside and uploads the chosen one

Archives are read in memory with size/count limits (zip-bomb guard) and nothing is ever executed.
Not supported: .aab (Play upload format, protobuf manifest - must be converted with bundletool first),
and non-Android files (ELF, Windows PE, scripts...), which are reported by name and type.
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import pyzipper

from .config import settings

APK_EXT = (".apk",)
BUNDLE_EXT = (".xapk", ".apks", ".apkm")
ARCHIVE_EXT = (".zip",)
ACCEPTED_EXT = APK_EXT + BUNDLE_EXT + ARCHIVE_EXT
MAX_ENTRIES = 5000
DEFAULT_PASSWORDS = (b"infected",)  # MalwareBazaar / malware-sharing convention

MAGIC_TYPES = [
    (b"\x7fELF", "a Linux/Android native ELF executable"),
    (b"MZ", "a Windows executable (PE)"),
    (b"dex\n", "a bare Android DEX file (not a full APK)"),
    (b"%PDF", "a PDF document"),
    (b"\xca\xfe\xba\xbe", "a Java class / Mach-O file"),
    (b"#!", "a script"),
]
EXT_TYPES = {".elf": "a Linux ELF executable", ".exe": "a Windows executable", ".dll": "a Windows library",
             ".dex": "a bare DEX file (not a full APK)", ".jar": "a Java archive", ".aab": "an Android App Bundle (.aab)",
             ".ipa": "an iOS app", ".sh": "a shell script", ".js": "a script", ".so": "a native library"}


class InputError(Exception):
    pass


@dataclass
class Ingested:
    apk_path: Path
    analysed_name: str
    input_kind: str      # apk | bundle | archive
    note: str = ""       # human-readable description of what was picked


@dataclass
class _Scan:
    passwords: list[bytes]
    found: list[tuple[str, bytes]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)   # "name (type)"
    locked: list[str] = field(default_factory=list)    # encrypted entries no password could open
    used_password: bool = False


def _describe(name: str, data: bytes | None) -> str:
    if data:
        for magic, label in MAGIC_TYPES:
            if data.startswith(magic):
                return label
    ext = Path(name).suffix.lower()
    return EXT_TYPES.get(ext, f"a '{ext or 'no extension'}' file")


def _check_limits(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise InputError(f"The archive has too many entries ({len(infos)}).")
    if sum(i.file_size for i in infos) > settings.max_upload_bytes * 4:
        raise InputError("The archive expands to more than 4x the upload limit; refusing to extract (zip-bomb guard).")


def _read(zf: pyzipper.AESZipFile, info: zipfile.ZipInfo, scan: _Scan) -> bytes | None:
    """Read one entry, trying the passwords for encrypted entries. None = could not decrypt."""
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
        if low.endswith(APK_EXT) or (depth == 0 and low.endswith(BUNDLE_EXT + ARCHIVE_EXT)) or info.flag_bits & 0x1:
            data = _read(zf, info, scan)
        else:
            data = None
        if data is None:
            if not info.flag_bits & 0x1:
                scan.skipped.append(f"{name} ({_describe(name, _peek(zf, info))})")
            continue
        if data[:4] == b"PK\x03\x04":
            try:
                with pyzipper.AESZipFile(io.BytesIO(data)) as inner:
                    if "AndroidManifest.xml" in inner.namelist():
                        scan.found.append((name, data))
                    elif depth == 0:
                        _scan(inner, scan, prefix=name + "/", depth=depth + 1)
                    else:
                        scan.skipped.append(f"{name} (an archive nested too deeply)")
                continue
            except zipfile.BadZipFile:
                pass
        scan.skipped.append(f"{name} ({_describe(name, data)})")


def _peek(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
    try:
        with zf.open(info) as fh:
            return fh.read(8)
    except Exception:
        return None


def _pick(cands: list[tuple[str, bytes]]) -> tuple[str, bytes]:
    """Split bundles: base.apk (or the one that is not a config.* split). Otherwise the largest APK."""
    def score(c):
        base = Path(c[0]).name.lower()
        return (base == "base.apk", not base.startswith(("config.", "split_")), len(c[1]))
    return max(cands, key=score)


def normalise(upload_path: Path, original_name: str, password: str = "") -> Ingested:
    low = original_name.lower()
    if low.endswith(".aab"):
        raise InputError("Android App Bundles (.aab) are a Play upload format and cannot be analysed directly. "
                         "Convert it with bundletool to an .apks/.apk first.")
    if not low.endswith(ACCEPTED_EXT):
        raise InputError("Unsupported file type. Upload an .apk, an .xapk/.apks/.apkm bundle, or a .zip containing APKs.")
    with open(upload_path, "rb") as fh:
        if fh.read(4) != b"PK\x03\x04":
            raise InputError("The file is not a ZIP/APK archive (missing PK header).")
    passwords = ([password.encode()] if password else []) + [p for p in DEFAULT_PASSWORDS if p != password.encode()]
    scan = _Scan(passwords=passwords)
    try:
        with pyzipper.AESZipFile(upload_path) as zf:
            if "AndroidManifest.xml" in zf.namelist():  # it's an APK whatever its extension
                return Ingested(upload_path, original_name, "apk")
            _scan(zf, scan)
    except zipfile.BadZipFile as exc:
        raise InputError(f"The archive is corrupted: {exc}") from exc
    except NotImplementedError as exc:
        raise InputError(f"The archive uses an unsupported compression method: {exc}") from exc

    if not scan.found:
        if low.endswith(APK_EXT) and not scan.locked:
            raise InputError("The archive has no AndroidManifest.xml, so it is not an Android APK.")
        if scan.locked and not scan.skipped:
            raise InputError("The archive is password-protected and the password did not work"
                             + (" (tried 'infected')" if not password else "") + ". Enter the archive password and try again.")
        shown = "; ".join(scan.skipped[:3]) + (f"; and {len(scan.skipped) - 3} more" if len(scan.skipped) > 3 else "")
        raise InputError(f"No Android APK was found inside this archive. It contains: {shown}. "
                         "This analyzer handles Android apps (.apk / split-APK bundles) only.")

    name, data = _pick(scan.found)
    out = upload_path.parent / "extracted.apk"
    out.write_bytes(data)
    kind = "bundle" if low.endswith(BUNDLE_EXT) or any(Path(n).name.lower().startswith(("config.", "split_")) for n, _ in scan.found) else "archive"
    others = len(scan.found) - 1
    lock = " (password-protected archive, opened)" if scan.used_password else ""
    if kind == "bundle":
        note = f"Split-APK bundle '{original_name}'{lock}: analysed the base APK '{name}'" + (f" ({others} split/config APKs not analysed separately)." if others else ".")
    else:
        note = f"Archive '{original_name}'{lock}: analysed '{name}'" + (f"; {others} other APK(s) in the archive were not analysed - upload them individually." if others else ".")
    return Ingested(out, Path(name).name, kind, note)
