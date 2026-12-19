"""MobSF REST API client + normaliser (Owner: Developer 1).

Workflow: /api/v1/upload -> /api/v1/scan -> /api/v1/report_json.
Only a compact, high-signal subset of the (very large) MobSF report is kept.
Key names follow MobSF's report context (app_name, package_name, permissions,
manifest_analysis, code_analysis, certificate_analysis, network_security, urls,
domains ...). Older and newer MobSF layouts are both handled defensively.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx

from ..config import settings
from ..schemas import Finding

SEVERITY_MAP = {
    "high": "high", "critical": "critical", "dangerous": "high", "bad": "high",
    "warning": "medium", "medium": "medium",
    "info": "info", "low": "low", "secure": "info", "good": "info", "hotspot": "low",
}


class MobSFError(RuntimeError):
    pass


def _headers() -> dict[str, str]:
    # MobSF accepts the key in Authorization (classic) or X-Mobsf-Api-Key (newer releases).
    return {"Authorization": settings.mobsf_api_key, "X-Mobsf-Api-Key": settings.mobsf_api_key}


def is_reachable(timeout: float = 3.0) -> bool:
    if not settings.mobsf_configured:
        return False
    try:
        httpx.get(settings.mobsf_url + "/", timeout=timeout)
        return True
    except httpx.HTTPError:
        return False


def run_scan(apk_path: Path, file_name: str) -> dict[str, Any]:
    """Upload, scan and fetch the JSON report. Raises MobSFError on any failure."""
    base = settings.mobsf_url
    timeout = httpx.Timeout(settings.mobsf_timeout, connect=10)
    try:
        with httpx.Client(timeout=timeout, headers=_headers()) as client:
            with open(apk_path, "rb") as fh:
                up = client.post(f"{base}/api/v1/upload", files={"file": (file_name or "app.apk", fh, "application/octet-stream")})
            up.raise_for_status()
            scan_hash = up.json().get("hash")
            if not scan_hash:
                raise MobSFError(f"Upload response had no hash: {up.text[:200]}")
            scan = client.post(f"{base}/api/v1/scan", data={"hash": scan_hash, "re_scan": 0})
            scan.raise_for_status()
            rep = client.post(f"{base}/api/v1/report_json", data={"hash": scan_hash})
            rep.raise_for_status()
            data = rep.json()
    except httpx.HTTPError as exc:
        raise MobSFError(f"MobSF request failed: {exc}") from exc
    except ValueError as exc:
        raise MobSFError(f"MobSF returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or "error" in data and len(data) <= 2:
        raise MobSFError(f"MobSF report error: {str(data)[:200]}")
    return data


def _sev(value: Any) -> str:
    return SEVERITY_MAP.get(str(value or "").strip().lower(), "info")


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def normalise(report: dict[str, Any]) -> dict[str, Any]:
    """Return {'findings': [Finding], 'urls': [...], 'domains': [...], 'bad_domains': [...], 'meta': {...}}."""
    findings: list[Finding] = []

    # Manifest analysis ------------------------------------------------------
    manifest = report.get("manifest_analysis") or {}
    manifest_items = manifest.get("manifest_findings") if isinstance(manifest, dict) else manifest
    for item in _as_list(manifest_items):
        if not isinstance(item, dict):
            continue
        sev = _sev(item.get("severity") or item.get("stat"))
        if sev in ("info",):
            continue
        title = str(item.get("title") or item.get("rule") or "Manifest finding")
        title = title.replace("<strong>", "").replace("</strong>", "").replace("<br>", " ")
        desc = str(item.get("description") or item.get("desc") or "")[:600]
        evidence = [str(x) for x in _as_list(item.get("component"))][:5] or ([str(item.get("name"))] if item.get("name") else [])
        findings.append(Finding(evidence_id="", type="scanner", severity=sev, title=f"MobSF manifest: {title[:140]}",  # type: ignore[arg-type]
                                description=desc, source="mobsf", capability=f"mobsf:manifest:{item.get('rule') or title[:40]}",
                                technical_evidence=evidence))

    # Code analysis ----------------------------------------------------------
    code = report.get("code_analysis") or {}
    code_findings = code.get("findings", code) if isinstance(code, dict) else {}
    if isinstance(code_findings, dict):
        for rule_id, item in code_findings.items():
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata", item)
            sev = _sev(meta.get("severity") or meta.get("level"))
            if sev not in ("high", "critical", "medium"):
                continue
            files = item.get("files") or {}
            file_list = list(files.keys())[:4] if isinstance(files, dict) else [str(f) for f in _as_list(files)][:4]
            refs = [f"{k}: {meta.get(k)}" for k in ("cwe", "owasp-mobile", "masvs") if meta.get(k)]
            findings.append(Finding(evidence_id="", type="scanner", severity=sev,  # type: ignore[arg-type]
                                    title=f"MobSF code: {str(meta.get('description') or rule_id)[:140]}",
                                    description=str(meta.get("description") or rule_id)[:600], source="mobsf",
                                    capability=f"mobsf:code:{rule_id}", technical_evidence=refs + file_list))

    # Certificate analysis ---------------------------------------------------
    cert = report.get("certificate_analysis") or {}
    for item in _as_list(cert.get("certificate_findings") if isinstance(cert, dict) else []):
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            sev = _sev(item[0])
            if sev == "info":
                continue
            title = str(item[2]) if len(item) > 2 else "Certificate finding"
            findings.append(Finding(evidence_id="", type="scanner", severity=sev, title=f"MobSF certificate: {title[:140]}",  # type: ignore[arg-type]
                                    description=str(item[1])[:600], source="mobsf", capability=f"mobsf:cert:{title[:40]}"))

    # Network security -------------------------------------------------------
    net = report.get("network_security") or {}
    net_items = net.get("network_findings") if isinstance(net, dict) else net
    for item in _as_list(net_items):
        if not isinstance(item, dict):
            continue
        sev = _sev(item.get("severity"))
        if sev == "info":
            continue
        scope = [str(s) for s in _as_list(item.get("scope"))][:5]
        findings.append(Finding(evidence_id="", type="scanner", severity=sev, title="MobSF network security configuration",  # type: ignore[arg-type]
                                description=str(item.get("description") or "")[:600], source="mobsf",
                                capability=f"mobsf:net:{str(item.get('description'))[:40]}", technical_evidence=scope))

    # URLs / domains ---------------------------------------------------------
    urls: list[str] = []
    for entry in _as_list(report.get("urls")):
        if isinstance(entry, dict):
            urls.extend(str(u) for u in _as_list(entry.get("urls")))
        elif isinstance(entry, str):
            urls.append(entry)
    domains = report.get("domains") or {}
    bad_domains = []
    if isinstance(domains, dict):
        for dom, meta in domains.items():
            if isinstance(meta, dict) and str(meta.get("bad", "")).lower() == "yes":
                bad_domains.append(dom)
    if bad_domains:
        findings.append(Finding(evidence_id="", type="network", severity="high", title="Domains flagged as malicious by MobSF",
                                description="MobSF's domain reputation check flagged one or more domains contacted by the code.",
                                source="mobsf", capability="net:bad_domain", technical_evidence=bad_domains[:10]))

    meta = {
        "app_name": report.get("app_name"),
        "package_name": report.get("package_name"),
        "version_name": report.get("version_name"),
        "security_score": (report.get("appsec") or {}).get("security_score") if isinstance(report.get("appsec"), dict) else None,
        "trackers": (report.get("trackers") or {}).get("detected_trackers") if isinstance(report.get("trackers"), dict) else None,
    }
    return {
        "findings": findings,
        "urls": sorted(set(urls))[:200],
        "domains": sorted(domains.keys())[:150] if isinstance(domains, dict) else [],
        "bad_domains": bad_domains,
        "meta": meta,
    }
