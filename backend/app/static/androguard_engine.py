"""Androguard-based static analysis (Owner: Developer 1).

Always runs (it is fast and provides identity, manifest, certificate and DEX
indicators). When MobSF is configured its findings are merged on top.
The APK is parsed as data only; nothing from it is ever executed.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import struct
import zipfile
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from ..schemas import AppInfo, CertificateInfo, Component, Finding, PermissionEntry, StaticAnalysis
from .rules import (
    CODE_INDICATORS,
    PACKER_LIBRARIES,
    PERMISSION_COMBINATIONS,
    SENSITIVE_PERMISSIONS,
    SUSPICIOUS_ENDPOINTS,
    URL_NOISE_HOSTS,
)

logging.getLogger("androguard").setLevel(logging.ERROR)
try:  # androguard 4 uses loguru
    from loguru import logger as _loguru

    _loguru.remove()
except Exception:  # pragma: no cover
    pass

from androguard.core.apk import APK  # noqa: E402

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~%]+(?::\d{1,5})?(?:/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#\[\]]*)?")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
MAX_STRINGS_PER_DEX = 400_000


class ApkValidationError(ValueError):
    """Raised when the uploaded file is not a parseable Android APK."""


# --------------------------------------------------------------------------- validation
def quick_validate(path: Path) -> None:
    """Cheap structural checks done synchronously on upload."""
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic != b"PK\x03\x04":
        raise ApkValidationError("The file is not a ZIP/APK archive (missing PK header).")
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile as exc:
        raise ApkValidationError(f"The archive is corrupted: {exc}") from exc
    if "AndroidManifest.xml" not in names:
        raise ApkValidationError("The archive has no AndroidManifest.xml, so it is not an Android APK.")
    if not any(n.endswith(".dex") for n in names):
        # Still analysable (manifest-only), but worth flagging.
        pass


def parse_apk(path: Path) -> APK:
    try:
        apk = APK(str(path))
    except Exception as exc:  # androguard raises many types
        raise ApkValidationError(f"Androguard could not parse the APK: {exc}") from exc
    if not apk.is_valid_APK() or not apk.get_package():
        raise ApkValidationError("The APK manifest could not be decoded (no package name found).")
    return apk


# --------------------------------------------------------------------------- identity
def _safe(fn, default=None):
    try:
        value = fn()
        return default if value is None else value
    except Exception:
        return default


def _to_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def extract_identity(apk: APK, sha256: str, sha1: str, md5: str, size: int, file_name: str) -> AppInfo:
    name = _safe(apk.get_app_name, "") or ""
    if name.startswith("@"):
        name = ""  # unresolved resource reference
    return AppInfo(
        name=name.strip()[:200],
        package_name=apk.get_package() or "",
        version_name=str(_safe(apk.get_androidversion_name, "") or ""),
        version_code=str(_safe(apk.get_androidversion_code, "") or ""),
        min_sdk=_to_int(_safe(apk.get_min_sdk_version)),
        target_sdk=_to_int(_safe(apk.get_target_sdk_version)),
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        size_bytes=size,
        file_name=file_name,
        main_activity=_safe(apk.get_main_activity),
    )


def extract_icon(apk: APK) -> Optional[tuple[bytes, str]]:
    """Return (bytes, extension) for the best raster launcher icon, or None."""
    files = _safe(apk.get_files, []) or []
    candidates: list[str] = []
    resolved = _safe(lambda: apk.get_app_icon())
    if resolved and resolved.lower().endswith((".png", ".webp")) and resolved in files:
        candidates.append(resolved)
    if not candidates:
        # Adaptive (XML) icon or no resources table: fall back to raster launcher files.
        base = Path(resolved).stem if resolved else None
        density_rank = ["xxxhdpi", "xxhdpi", "xhdpi", "hdpi", "mdpi", "ldpi", ""]

        def score(fname: str) -> tuple[int, int]:
            stem = Path(fname).stem.lower()
            name_score = 0 if (base and stem == base.lower()) else (1 if "launcher" in stem else 2)
            folder = fname.split("/")[1] if fname.count("/") >= 2 else ""
            dens = next((i for i, d in enumerate(density_rank) if d and d in folder), len(density_rank))
            return (name_score, dens)

        raster = [
            f for f in files
            if f.startswith("res/") and f.lower().endswith((".png", ".webp"))
            and ("mipmap" in f or "drawable" in f)
            and (("launcher" in Path(f).stem.lower()) or (base and Path(f).stem.lower() == base.lower())
                 or Path(f).stem.lower() in {"icon", "app_icon", "ic_app"})
            and "foreground" not in f and "background" not in f
        ]
        candidates = sorted(raster, key=score)
    for cand in candidates:
        data = _safe(lambda c=cand: apk.get_file(c))
        if data and len(data) > 64:
            ext = "webp" if cand.lower().endswith(".webp") else "png"
            return data, ext
    return None


# --------------------------------------------------------------------------- manifest
def _bool_attr(el, attr: str) -> Optional[bool]:
    raw = el.get(ANDROID_NS + attr)
    if raw is None:
        return None
    return str(raw).lower() in {"true", "1", "-1", "0xffffffff"}


def _components(apk: APK, target_sdk: Optional[int]) -> list[Component]:
    xml = _safe(apk.get_android_manifest_xml)
    if xml is None:
        return []
    package = apk.get_package() or ""
    out: list[Component] = []
    app_el = xml.find("application")
    if app_el is None:
        return []
    for el in app_el:
        tag = el.tag if isinstance(el.tag, str) else ""
        if tag not in {"activity", "activity-alias", "service", "receiver", "provider"}:
            continue
        name = el.get(ANDROID_NS + "name") or "(unnamed)"
        if name.startswith("."):
            name = package + name
        actions = [
            a.get(ANDROID_NS + "name") or ""
            for f in el.findall("intent-filter")
            for a in f.findall("action")
        ]
        explicit = _bool_attr(el, "exported")
        if explicit is not None:
            exported, reason = explicit, "android:exported attribute"
        elif actions:
            exported = (target_sdk or 0) < 31
            reason = "implicit (has intent-filter)" if exported else "not exported (targetSdk >= 31 requires explicit flag)"
        elif tag == "provider" and (target_sdk or 0) < 17:
            exported, reason = True, "implicit (provider default for targetSdk < 17)"
        else:
            exported, reason = False, "default"
        out.append(
            Component(
                kind=tag,  # type: ignore[arg-type]
                name=name,
                exported=exported,
                exported_reason=reason,
                permission=el.get(ANDROID_NS + "permission"),
                intent_actions=[a for a in actions if a][:10],
            )
        )
    return out


def _application_flags(apk: APK) -> dict:
    xml = _safe(apk.get_android_manifest_xml)
    app_el = xml.find("application") if xml is not None else None
    if app_el is None:
        return {}
    return {
        "debuggable": _bool_attr(app_el, "debuggable"),
        "allow_backup": _bool_attr(app_el, "allowBackup"),
        "uses_cleartext_traffic": _bool_attr(app_el, "usesCleartextTraffic"),
        "network_security_config": app_el.get(ANDROID_NS + "networkSecurityConfig"),
        "test_only": _bool_attr(app_el, "testOnly"),
    }


# --------------------------------------------------------------------------- certificate
def _certificate(apk: APK) -> CertificateInfo:
    info = CertificateInfo()
    schemes = []
    for label, fn in (("v1", apk.is_signed_v1), ("v2", apk.is_signed_v2), ("v3", apk.is_signed_v3)):
        if _safe(fn, False):
            schemes.append(label)
    info.schemes = schemes
    info.signed = bool(schemes)
    certs = _safe(apk.get_certificates, []) or []
    if not certs:
        return info
    cert = certs[0]
    try:
        info.subject = cert.subject.human_friendly
        info.issuer = cert.issuer.human_friendly
        info.serial_number = format(cert.serial_number, "x")
        info.sha256_fingerprint = cert.sha256_fingerprint.replace(" ", ":")
        info.sha1_fingerprint = cert.sha1_fingerprint.replace(" ", ":")
        validity = cert["tbs_certificate"]["validity"]
        info.valid_from = str(validity["not_before"].native)
        info.valid_to = str(validity["not_after"].native)
        info.self_signed = cert.self_signed in ("yes", "maybe")
        info.signature_algorithm = str(cert.signature_algo)
        info.debug_certificate = "android debug" in info.subject.lower()
    except Exception:  # certificate parsing is best-effort
        pass
    return info


# --------------------------------------------------------------------------- DEX strings
def _uleb128(buf: bytes, off: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, off
        shift += 7


def dex_strings(dex: bytes) -> list[str]:
    """Read the DEX string table (fast, no full disassembly)."""
    if len(dex) < 0x70 or not dex.startswith(b"dex\n"):
        return []
    count, table_off = struct.unpack_from("<II", dex, 0x38)
    count = min(count, MAX_STRINGS_PER_DEX)
    out = []
    for i in range(count):
        try:
            (data_off,) = struct.unpack_from("<I", dex, table_off + i * 4)
            _, start = _uleb128(dex, data_off)
            end = dex.index(b"\x00", start)
            out.append(dex[start:end].decode("utf-8", errors="replace"))
        except (struct.error, ValueError, IndexError):
            break
    return out


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:)'\"]")


def _is_noise_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host or "." not in host:
        return True
    full = url.lower()
    return any(host == n or host.endswith("." + n) or n in full for n in URL_NOISE_HOSTS)


def _interesting_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return False
    if any(addr in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "255.255.255.0/24")):
        return False
    first = int(ip.split(".")[0])
    return first != 0


# --------------------------------------------------------------------------- main entry
def analyse(apk: APK) -> StaticAnalysis:
    target_sdk = _to_int(_safe(apk.get_target_sdk_version))
    result = StaticAnalysis(engine="androguard", engines_attempted=["androguard"])
    findings: list[Finding] = []

    # Permissions -------------------------------------------------------------
    details = _safe(apk.get_details_permissions, {}) or {}
    requested = sorted(set(_safe(apk.get_permissions, []) or []))
    # Permissions declared on components (e.g. accessibility/device-admin services) count as capabilities too.
    comps = _components(apk, target_sdk)
    component_perms = {c.permission for c in comps if c.permission}
    perm_entries = []
    for perm in requested:
        level = "unknown"
        desc = ""
        if perm in details and details[perm]:
            level = str(details[perm][0] or "unknown")
            desc = str(details[perm][2] or "") if len(details[perm]) > 2 else ""
        known = SENSITIVE_PERMISSIONS.get(perm)
        perm_entries.append(
            PermissionEntry(
                name=perm,
                short_name=perm.split(".")[-1],
                protection_level=level,
                description=known[3] if known else desc,
                sensitive=bool(known and known[2] > 0),
                capability=known[0] if known else None,
            )
        )
    result.permissions = perm_entries
    effective_perms = set(requested) | component_perms

    for perm in sorted(effective_perms):
        known = SENSITIVE_PERMISSIONS.get(perm)
        if not known or known[2] <= 0:
            continue
        capability, severity, _weight, desc = known
        via = "requested in manifest" if perm in requested else "declared as a component permission"
        findings.append(Finding(
            evidence_id="", type="permission", severity=severity,  # type: ignore[arg-type]
            title=f"Sensitive permission: {perm.split('.')[-1]}",
            description=desc, source="androguard", capability=capability,
            technical_evidence=[f"{perm} ({via})"],
        ))

    for combo_id, groups, severity, _weight, title, desc in PERMISSION_COMBINATIONS:
        matched = []
        for group in groups:
            hit = [p for p in group if p in effective_perms]
            if not hit:
                break
            matched.extend(hit)
        else:
            findings.append(Finding(
                evidence_id="", type="permission_combination", severity=severity,  # type: ignore[arg-type]
                title=title, description=desc, source="rules", capability=f"combo:{combo_id}",
                technical_evidence=matched,
            ))

    # Components --------------------------------------------------------------
    result.components = comps
    counts: dict[str, int] = {}
    for c in comps:
        counts[c.kind] = counts.get(c.kind, 0) + 1
        if c.exported:
            counts[f"exported_{c.kind}"] = counts.get(f"exported_{c.kind}", 0) + 1
    result.component_counts = counts
    main_activity = _safe(apk.get_main_activity)
    for c in comps:
        if not c.exported or c.permission or c.name == main_activity:
            continue
        if c.kind == "activity" and any(a == "android.intent.action.MAIN" for a in c.intent_actions):
            continue
        severity = "medium" if c.kind in {"provider", "service"} else "low"
        findings.append(Finding(
            evidence_id="", type="component", severity=severity,  # type: ignore[arg-type]
            title=f"Exported {c.kind} without permission",
            description=f"Other apps on the device can start or access this {c.kind} without needing any permission.",
            source="androguard", capability=f"exported:{c.kind}",
            technical_evidence=[c.name, f"exported: {c.exported_reason}"] + ([f"actions: {', '.join(c.intent_actions[:4])}"] if c.intent_actions else []),
        ))

    # Application flags -------------------------------------------------------
    flags = _application_flags(apk)
    result.application_flags = flags
    if flags.get("debuggable"):
        findings.append(Finding(
            evidence_id="", type="configuration", severity="high",
            title="App is debuggable", capability="cfg:debuggable",
            description="The app is built in debug mode. Store releases are never debuggable; this suggests a test, modified or repackaged build.",
            source="androguard", technical_evidence=['android:debuggable="true"'],
        ))
    if flags.get("uses_cleartext_traffic"):
        findings.append(Finding(
            evidence_id="", type="configuration", severity="medium",
            title="Allows unencrypted (HTTP) traffic", capability="cfg:cleartext",
            description="The app explicitly allows unencrypted network traffic, which can expose data on public Wi-Fi.",
            source="androguard", technical_evidence=['android:usesCleartextTraffic="true"'],
        ))
    if flags.get("allow_backup") is True:
        findings.append(Finding(
            evidence_id="", type="configuration", severity="info",
            title="App data can be backed up", capability="cfg:backup",
            description="App data can be copied via device backup (adb backup), which may expose stored data.",
            source="androguard", technical_evidence=['android:allowBackup="true"'],
        ))
    if flags.get("test_only"):
        findings.append(Finding(
            evidence_id="", type="configuration", severity="medium",
            title="Test-only build", capability="cfg:test_only",
            description="The app is marked test-only, which is unusual for a distributed app.",
            source="androguard", technical_evidence=['android:testOnly="true"'],
        ))

    # Certificate -------------------------------------------------------------
    cert = _certificate(apk)
    result.certificate = cert
    if not cert.signed:
        findings.append(Finding(
            evidence_id="", type="certificate", severity="high", capability="cert:unsigned",
            title="APK is not signed",
            description="Android will refuse to install an unsigned APK. An unsigned file was probably modified after building.",
            source="androguard", technical_evidence=["No v1/v2/v3 signature found"],
        ))
    if cert.debug_certificate:
        findings.append(Finding(
            evidence_id="", type="certificate", severity="medium", capability="cert:debug",
            title="Signed with a debug certificate",
            description="The APK is signed with Android's default debug key, which official store releases never use.",
            source="androguard", technical_evidence=[f"Subject: {cert.subject}"],
        ))
    if cert.signed and cert.schemes == ["v1"] and (_to_int(_safe(apk.get_min_sdk_version)) or 0) < 24:
        findings.append(Finding(
            evidence_id="", type="certificate", severity="low", capability="cert:v1_only",
            title="Only legacy v1 (JAR) signature",
            description="Only the legacy signature scheme is used, which is vulnerable to the Janus tampering flaw on Android 5-8.",
            source="androguard", technical_evidence=["Signature schemes: v1 only", f"minSdk {apk.get_min_sdk_version()}"],
        ))

    # Native libraries / packers ---------------------------------------------
    files = _safe(apk.get_files, []) or []
    libs = sorted({Path(f).name for f in files if f.startswith("lib/") and f.endswith(".so")})
    result.native_libraries = libs[:100]
    packers = sorted({vendor for lib in libs for key, vendor in PACKER_LIBRARIES.items() if key in lib.lower()})
    if packers:
        findings.append(Finding(
            evidence_id="", type="code", severity="medium", capability="packer",
            title="Commercial packer / protector detected",
            description="The app's code is wrapped by a protector, which hides it from static analysis. Legitimate apps use this to prevent copying; malware uses it to evade scanners.",
            source="androguard", technical_evidence=[f"{v}" for v in packers] + [l for l in libs if any(k in l.lower() for k in PACKER_LIBRARIES)][:5],
        ))

    # DEX string table --------------------------------------------------------
    all_strings: set[str] = set()
    dex_names = sorted(_safe(lambda: list(apk.get_dex_names()), []) or [])
    result.dex_files = dex_names
    for name in dex_names:
        data = _safe(lambda n=name: apk.get_file(n))
        if data:
            all_strings.update(dex_strings(data))

    for rule_id, rule in CODE_INDICATORS.items():
        hits: list[str] = []
        classes = [c for c in rule.get("classes", []) if c in all_strings]
        methods = [m for m in rule.get("methods", []) if m in all_strings]
        if rule.get("classes"):
            if classes and (not rule.get("methods") or methods):
                hits = classes + methods
        needles = rule.get("strings", [])
        if needles:
            str_hits = sorted({n for n in needles for s in all_strings if n in s})
            hits.extend(str_hits)
        if hits:
            findings.append(Finding(
                evidence_id="", type="code", severity=rule["severity"],
                title=rule["title"], description=rule["description"] + " A code reference shows capability, not proof that it is used.",
                source="androguard", capability=rule["capability"],
                technical_evidence=[f"DEX reference: {h}" for h in hits[:6]],
            ))

    urls: set[str] = set()
    ips: set[str] = set()
    for s in all_strings:
        if "http" in s:
            for m in URL_RE.findall(s):
                u = _clean_url(m)
                if not _is_noise_url(u):
                    urls.add(u[:300])
        if s.count(".") >= 3:
            for m in IPV4_RE.findall(s):
                if _interesting_ip(m):
                    ips.add(m)
    result.urls = sorted(urls)[:200]
    result.domains = sorted({(urlparse(u).hostname or "").lower() for u in urls if urlparse(u).hostname})[:150]
    result.ip_addresses = sorted(ips)[:50]

    suspicious_hits: dict[str, list[str]] = {}
    for u in urls:
        for needle, (label, _w, _d) in SUSPICIOUS_ENDPOINTS.items():
            if needle in u.lower():
                suspicious_hits.setdefault(needle, []).append(u)
    for needle, hit_urls in sorted(suspicious_hits.items()):
        label, _w, desc = SUSPICIOUS_ENDPOINTS[needle]
        findings.append(Finding(
            evidence_id="", type="network", severity="high" if _w >= 6 else "medium",
            title=f"Suspicious endpoint: {label}", description=desc,
            source="androguard", capability=f"net:{label}",
            technical_evidence=sorted(hit_urls)[:5],
        ))
    if ips:
        findings.append(Finding(
            evidence_id="", type="network", severity="medium" if len(ips) >= 1 else "low",
            title="Hardcoded IP addresses",
            description="The code contains hardcoded IP addresses. Apps normally use domain names; fixed IPs are common for command-and-control servers, but can also be harmless (e.g. DNS servers).",
            source="androguard", capability="net:hardcoded_ip",
            technical_evidence=sorted(ips)[:10],
        ))
    cleartext = sorted(u for u in urls if u.startswith("http://"))
    if cleartext:
        findings.append(Finding(
            evidence_id="", type="network", severity="low",
            title="Unencrypted HTTP URLs in code",
            description="The code contains plain HTTP URLs. Data sent to them is not encrypted.",
            source="androguard", capability="net:http_urls",
            technical_evidence=cleartext[:8],
        ))

    result.findings = assign_ids(findings)
    return result


_PREFIX = {
    "permission": "PERM", "permission_combination": "COMBO", "component": "COMP", "configuration": "CFG",
    "certificate": "CERT", "code": "CODE", "network": "NET", "scanner": "SCAN", "dynamic": "DYN", "identity": "ID",
    "behaviour": "BEH",
}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def assign_ids(findings: list[Finding]) -> list[Finding]:
    """Deterministic evidence IDs (stable across cache reloads)."""
    findings = sorted(findings, key=lambda f: (list(_PREFIX).index(f.type), _SEV_ORDER[f.severity], f.title))
    counters: dict[str, int] = {}
    for f in findings:
        prefix = _PREFIX[f.type]
        counters[prefix] = counters.get(prefix, 0) + 1
        f.evidence_id = f"{prefix}-{counters[prefix]:03d}"
    return findings
