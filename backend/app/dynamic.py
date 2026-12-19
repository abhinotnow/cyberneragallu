"""Dynamic-analysis adapters (Owner: Developer 2).

Looks up EXISTING sandbox reports by SHA-256. Providers are tried in order,
using only those with a key configured:
  1. VirusTotal       GET /api/v3/files/{sha256} + /behaviour_summary   (x-apikey)
  2. Hybrid Analysis  GET /api/v2/search/hash?hash= + /report/{id}/summary  (api-key)
  3. Hatching Triage  GET /api/v0/search?query=sha256: + /samples/{id}/overview.json
The first provider with a report wins. The APK is never uploaded.
No key configured -> status "not_performed". Nothing is ever fabricated.
"""
from __future__ import annotations

import httpx

from .config import settings
from .schemas import DynamicAnalysis, Finding

NOT_PERFORMED = "Dynamic analysis was not performed for this scan."


def run_dynamic_lookup(sha256: str) -> DynamicAnalysis:
    providers = []
    if settings.virustotal_api_key:
        providers.append(_virustotal)
    if settings.hybrid_analysis_api_key:
        providers.append(_hybrid_analysis)
    if settings.triage_api_key:
        providers.append(_triage)
    if not providers:
        return DynamicAnalysis(status="not_performed", provider=None,
                               message=NOT_PERFORMED + " No sandbox provider is configured (set VIRUSTOTAL_API_KEY, HYBRID_ANALYSIS_API_KEY or TRIAGE_API_KEY).")
    results = []
    for fn in providers:
        try:
            res = fn(sha256)
        except Exception as exc:  # an adapter bug must never break the pipeline
            res = DynamicAnalysis(status="unavailable", provider=fn.__name__.strip("_"), message=f"{NOT_PERFORMED} Lookup error: {str(exc)[:120]}")
        if res.status == "completed":
            return res
        results.append(res)
    status = "no_existing_report" if any(r.status == "no_existing_report" for r in results) else "unavailable"
    detail = " ".join(f"{r.provider}: {r.message.replace(NOT_PERFORMED, '').strip()}" for r in results)
    return DynamicAnalysis(status=status, provider=", ".join(r.provider or "" for r in results), message=f"{NOT_PERFORMED} {detail}")


def _sev(n: float, high: float, medium: float) -> str:
    return "high" if n >= high else "medium" if n >= medium else "low"


def _virustotal(sha256: str) -> DynamicAnalysis:
    base = settings.virustotal_url
    name = "VirusTotal"
    try:
        with httpx.Client(timeout=settings.dynamic_timeout, headers={"x-apikey": settings.virustotal_api_key}) as client:
            meta = client.get(f"{base}/files/{sha256}")
            if meta.status_code == 404:
                return DynamicAnalysis(status="no_existing_report", provider=name, message=NOT_PERFORMED + " VirusTotal has no record of this SHA-256.")
            meta.raise_for_status()
            attrs = (meta.json().get("data") or {}).get("attributes") or {}
            beh = client.get(f"{base}/files/{sha256}/behaviour_summary")
            summary = (beh.json().get("data") or {}) if beh.status_code == 200 else {}
    except (httpx.HTTPError, ValueError) as exc:
        return DynamicAnalysis(status="unavailable", provider=name, message=NOT_PERFORMED + f" VirusTotal lookup failed: {str(exc)[:160]}")

    findings: list[Finding] = []
    n = 0

    def add(sev, title, desc, evidence, cap):
        nonlocal n
        n += 1
        findings.append(Finding(evidence_id=f"DYN-{n:03d}", type="dynamic", severity=sev, source="virustotal",  # type: ignore[arg-type]
                                capability=cap, title=title[:150], description=desc[:500], technical_evidence=[str(e)[:200] for e in evidence][:8]))

    stats = attrs.get("last_analysis_stats") or {}
    malicious, suspicious = int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0)
    total = sum(int(v or 0) for k, v in stats.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
    label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or ""
    if malicious or suspicious:
        add("critical" if malicious >= 10 else "high" if malicious >= 5 else "medium" if malicious >= 2 else "low",
            f"Antivirus reputation: {malicious}/{total} engines flag this file",
            "Existing VirusTotal scan results for this exact file (SHA-256 match): independent antivirus engines flag it. "
            "This is reputation evidence, not observed runtime behaviour." + (f" Suggested label: {label}." if label else ""),
            [f"malicious={malicious}", f"suspicious={suspicious}", f"total={total}"], "dyn:av_reputation")
        findings[-1].weight = float(min(25.0, 2.0 + 1.6 * malicious))  # scales with how many engines agree
    if label and malicious >= 3:
        add("critical" if malicious >= 10 else "high", f"Known malware family: {label}",
            f"Several antivirus engines classify this exact file as '{label}'.",
            [f"suggested_threat_label={label}", f"{malicious} engines"], "dyn:family")
        findings[-1].weight = 10.0 if malicious >= 5 else 6.0

    for t in (summary.get("mitre_attack_techniques") or [])[:10]:
        raw = str(t.get("severity", "")).upper()
        sev = "high" if "HIGH" in raw else "medium" if "MEDIUM" in raw else "low"
        add(sev, f"Sandbox behaviour: {t.get('signature_description') or t.get('id')}",
            f"Observed in VirusTotal sandbox runs (MITRE {t.get('id', '?')}).", [t.get("id", "")], f"dyn:mitre:{t.get('id')}")
    hosts = [f"{x.get('destination_ip')}:{x.get('destination_port')}" for x in (summary.get("ip_traffic") or []) if x.get("destination_ip")]
    dns = [x.get("hostname") for x in (summary.get("dns_lookups") or []) if x.get("hostname")]
    http = [x.get("url") for x in (summary.get("http_conversations") or []) if x.get("url")]
    if hosts or dns or http:
        add("medium", "Network activity observed at runtime",
            "The app contacted these hosts while running in a sandbox. Network activity alone is normal; check the destinations.",
            (http + dns + hosts)[:8], "dyn:network")
    calls = summary.get("calls_highlighted") or []
    if calls:
        add("low", "Sensitive API calls observed at runtime", "API calls highlighted by the sandbox during execution.", calls[:8], "dyn:calls")

    sandboxed = bool(summary)
    # VirusTotal has no sandbox verdict score: the antivirus ratio is reputation and is reported as av_malicious/av_total.
    score = None
    tags = sorted(set((summary.get("tags") or []) + (attrs.get("tags") or [])))[:20]
    msg = (f"Existing VirusTotal report: {malicious}/{total} antivirus engines flag this file"
           + ("; sandbox behaviour summary included." if sandboxed else "; no sandbox behaviour summary is available."))
    return DynamicAnalysis(status="completed", provider=name, score=score, family=[label] if label else [], tags=tags,
                           report_url=f"https://www.virustotal.com/gui/file/{sha256}/behavior", findings=findings, message=msg,
                           av_malicious=malicious, av_total=total)


def _hybrid_analysis(sha256: str) -> DynamicAnalysis:
    base = settings.hybrid_analysis_url
    name = "Hybrid Analysis"
    headers = {"api-key": settings.hybrid_analysis_api_key, "User-Agent": "Falcon Sandbox", "accept": "application/json"}
    try:
        with httpx.Client(timeout=settings.dynamic_timeout, headers=headers) as client:
            r = client.get(f"{base}/search/hash", params={"hash": sha256})
            if r.status_code == 404:
                return DynamicAnalysis(status="no_existing_report", provider=name, message=NOT_PERFORMED + " Hybrid Analysis has no report for this SHA-256.")
            r.raise_for_status()
            data = r.json()
            reports = data.get("reports") if isinstance(data, dict) else data
            reports = [x for x in (reports or []) if isinstance(x, dict)]
            if not reports:
                return DynamicAnalysis(status="no_existing_report", provider=name, message=NOT_PERFORMED + " Hybrid Analysis has no report for this SHA-256.")
            rep = reports[0]
            if rep.get("id") and "signatures" not in rep:
                s2 = client.get(f"{base}/report/{rep['id']}/summary")
                if s2.status_code == 200:
                    rep = {**rep, **s2.json()}
    except (httpx.HTTPError, ValueError) as exc:
        return DynamicAnalysis(status="unavailable", provider=name, message=NOT_PERFORMED + f" Hybrid Analysis lookup failed: {str(exc)[:160]}")

    findings: list[Finding] = []
    for sig in (rep.get("signatures") or []):
        lvl = int(sig.get("threat_level") or 0)
        if lvl < 1:
            continue
        findings.append(Finding(evidence_id=f"DYN-{len(findings) + 1:03d}", type="dynamic", severity="high" if lvl >= 2 else "medium",
                                source="hybrid_analysis", capability=f"dyn:{sig.get('name')}",
                                title=f"Sandbox behaviour: {sig.get('name') or 'signature'}"[:150],
                                description=str(sig.get("description") or "")[:500],
                                technical_evidence=[f"category: {sig.get('category')}", f"threat level {lvl}"]))
        if len(findings) >= 15:
            break
    hosts = (rep.get("domains") or []) + (rep.get("hosts") or [])
    if hosts:
        findings.append(Finding(evidence_id=f"DYN-{len(findings) + 1:03d}", type="dynamic", severity="medium", source="hybrid_analysis",
                                capability="dyn:network", title="Network activity observed at runtime",
                                description="Hosts contacted while running in the Hybrid Analysis sandbox.", technical_evidence=[str(h) for h in hosts[:8]]))
    ts = rep.get("threat_score")
    score = round(float(ts) / 10, 1) if isinstance(ts, (int, float)) else None  # 0-100 -> 0-10
    verdict = rep.get("verdict") or "unknown"
    family = [rep["vx_family"]] if rep.get("vx_family") else []
    url_id = rep.get("id") or rep.get("job_id") or sha256
    return DynamicAnalysis(status="completed", provider=name, score=score, family=family,
                           tags=[str(t) for t in (rep.get("classification_tags") or rep.get("tags") or [])][:20],
                           report_url=f"https://www.hybrid-analysis.com/sample/{sha256}", findings=findings,
                           message=f"Existing Hybrid Analysis sandbox report found (verdict: {verdict}"
                                   + (f", threat score {ts}/100" if ts is not None else "") + f", environment: {rep.get('environment_description') or '?'}).")


def _triage(sha256: str) -> DynamicAnalysis:
    headers = {"Authorization": f"Bearer {settings.triage_api_key}"}
    base = settings.triage_url
    try:
        with httpx.Client(timeout=settings.dynamic_timeout, headers=headers) as client:
            search = client.get(f"{base}/search", params={"query": f"sha256:{sha256}"})
            search.raise_for_status()
            samples = [s for s in (search.json().get("data") or []) if s.get("status") in ("reported", "finished")]
            if not samples:
                return DynamicAnalysis(status="no_existing_report", provider="Hatching Triage",
                                       message=NOT_PERFORMED + " Triage has no existing sandbox report for this SHA-256, and live submission is disabled to protect confidential APKs.")
            sample_id = samples[0]["id"]
            ov = client.get(f"{base}/samples/{sample_id}/overview.json")
            ov.raise_for_status()
            overview = ov.json()
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        return DynamicAnalysis(status="unavailable", provider="Hatching Triage",
                               message=NOT_PERFORMED + f" The sandbox lookup failed: {str(exc)[:160]}")

    score = (overview.get("analysis") or {}).get("score")
    families: set[str] = set()
    tags: set[str] = set()
    findings: list[Finding] = []
    n = 0
    for target in overview.get("targets") or []:
        families.update(f for f in (target.get("family") or []) if f)
        tags.update(t for t in (target.get("tags") or []) if t)
        for sig in target.get("signatures") or []:
            sig_score = sig.get("score") or 0
            if sig_score < 3:
                continue
            n += 1
            sev = "high" if sig_score >= 8 else "medium" if sig_score >= 5 else "low"
            findings.append(Finding(
                evidence_id=f"DYN-{n:03d}", type="dynamic", severity=sev, source="triage",  # type: ignore[arg-type]
                capability=f"dyn:{sig.get('name') or sig.get('label')}",
                title=f"Sandbox behaviour: {sig.get('name') or sig.get('label') or 'signature'}"[:150],
                description=str(sig.get("desc") or sig.get("name") or "")[:500],
                technical_evidence=[f"Triage signature score {sig_score}/10"] + [f"tag: {t}" for t in (sig.get("tags") or [])[:4]],
            ))
            if n >= 15:
                break
    c2 = [c for e in (overview.get("extracted") or []) for c in ((e.get("config") or {}).get("c2") or [])]
    if c2:
        n += 1
        findings.append(Finding(evidence_id=f"DYN-{n:03d}", type="dynamic", severity="high", source="triage", capability="dyn:c2",
                                title="Command-and-control configuration extracted",
                                description="The sandbox extracted command-and-control server addresses from this sample.",
                                technical_evidence=[str(c) for c in c2[:6]]))
    return DynamicAnalysis(
        status="completed", provider="Hatching Triage", score=score,
        report_url=f"https://tria.ge/{sample_id}", family=sorted(families), tags=sorted(tags)[:20], findings=findings,
        message=f"Existing Hatching Triage sandbox report found (score {score}/10)." if score is not None else "Existing Hatching Triage sandbox report found.",
    )
