"""Transparent, evidence-based risk evaluation (Owner: Developer 3).

Score = sum of capped category subtotals (0-100). Inside each category,
findings that describe the SAME capability are de-duplicated:
    capability points = strongest finding + 25% of the others (corroboration)
and code findings that merely confirm an already-scored permission capability
count at 50%. Weights are documented in docs/RISK_SCORING.md.
The score is an explainable indicator, NOT a calibrated malware probability.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Optional

from .schemas import DynamicAnalysis, Finding, GooglePlayVerification, RiskAssessment, RiskContribution, StaticAnalysis
from .static.rules import CODE_INDICATORS, PERMISSION_COMBINATIONS, SENSITIVE_PERMISSIONS, SUSPICIOUS_ENDPOINTS

CATEGORY_CAPS = {
    "permissions": 30,
    "permission_combinations": 20,
    "code_indicators": 25,
    "configuration": 15,
    "network": 15,
    "scanner": 12,
    "dynamic": 35,
    "identity": 15,
    "behaviour": 45,   # generic-file behaviour rules (executables, scripts, documents)
    "behaviour_combinations": 25,
}
_CATEGORY_BY_TYPE = {"behaviour": "behaviour", "code": "code_indicators", "configuration": "configuration", "certificate": "configuration",
                     "network": "network", "scanner": "scanner", "dynamic": "dynamic", "identity": "identity"}
THRESHOLD_HIGH = 60
THRESHOLD_SUSPICIOUS = 30
AV_HIGH_ENGINES = 10        # VirusTotal engines flagging the exact hash that escalate to High Risk
AV_SUSPICIOUS_ENGINES = 3   # ... that raise the result to at least Suspicious
CAPABILITY_CAP = 12

_COMBO_W = {cid: w for cid, _g, _s, w, _t, _d in PERMISSION_COMBINATIONS}
_CODE_W = {rule["title"]: rule["weight"] for rule in CODE_INDICATORS.values()}
_NET_W = {label: w for (label, w, _d) in SUSPICIOUS_ENDPOINTS.values()}
_CFG_W = {"cfg:debuggable": 8, "cfg:cleartext": 3, "cfg:backup": 0.5, "cfg:test_only": 4,
          "cert:unsigned": 10, "cert:debug": 5, "cert:v1_only": 2}
_COMPONENT_W = {"provider": 2, "service": 2, "receiver": 1, "activity": 1, "activity-alias": 1}
_SEV_W = {"critical": 5, "high": 3, "medium": 1, "low": 0.5, "info": 0}
_DYN_W = {"critical": 10, "high": 8, "medium": 4, "low": 1, "info": 0}

# Play categories where a capability is commonly expected (explanation context only, never changes the score).
EXPECTED_BY_GENRE = {
    "communication": {"sms", "calls", "contacts", "camera_mic", "notifications"},
    "social": {"camera_mic", "contacts", "location"},
    "maps & navigation": {"location"},
    "travel & local": {"location"},
    "photography": {"camera_mic", "storage"},
    "tools": {"accessibility", "overlay", "app_inventory", "storage"},
    "finance": {"sms", "device_identity", "root"},
    "productivity": {"storage", "calendar", "contacts"},
}


def _weight(f: Finding) -> tuple[str, float]:
    """Return (category, raw points) for a finding."""
    if f.weight is not None and f.type in _CATEGORY_BY_TYPE:
        if (f.capability or "").startswith("combo:"):
            return "behaviour_combinations", float(f.weight)
        return _CATEGORY_BY_TYPE[f.type], float(f.weight)
    if f.type == "permission":
        perm = (f.technical_evidence[0] if f.technical_evidence else "").split(" ")[0]
        return "permissions", float(SENSITIVE_PERMISSIONS.get(perm, ("", "", 0, ""))[2])
    if f.type == "permission_combination":
        return "permission_combinations", float(_COMBO_W.get((f.capability or "").split(":", 1)[-1], 3))
    if f.type == "code":
        if f.capability == "packer":
            return "code_indicators", 8.0
        return "code_indicators", float(_CODE_W.get(f.title, 2))
    if f.type in ("configuration", "certificate"):
        return "configuration", float(_CFG_W.get(f.capability or "", 1))
    if f.type == "component":
        kind = (f.capability or "exported:activity").split(":", 1)[-1]
        return "configuration", float(_COMPONENT_W.get(kind, 1))
    if f.type == "network":
        cap = f.capability or ""
        if cap == "net:hardcoded_ip":
            return "network", 3.0
        if cap == "net:http_urls":
            return "network", 1.0
        if cap == "net:bad_domain":
            return "network", 8.0
        return "network", float(_NET_W.get(cap.split(":", 1)[-1], 3))
    if f.type == "scanner":
        return "scanner", _SEV_W[f.severity]
    if f.type == "dynamic":
        return "dynamic", float(_DYN_W[f.severity])
    if f.type == "identity":
        return "identity", 15.0 if f.severity == "high" else 8.0
    return "scanner", 0.0


def evaluate(static: Optional[StaticAnalysis], dynamic: Optional[DynamicAnalysis],
             google: Optional[GooglePlayVerification], google_enabled: bool) -> RiskAssessment:
    ra = RiskAssessment()
    if static is None or static.status != "completed":
        ra.category = "Inconclusive"
        ra.rationale.append("Static analysis did not complete, so no reliable risk assessment can be made.")
        return ra

    findings: list[Finding] = list(static.findings)
    if dynamic and dynamic.status == "completed":
        findings += dynamic.findings
    if google_enabled and google is not None:
        findings += google.findings  # only populated in ON mode

    # group by (category, capability)
    grouped: dict[tuple[str, str], list[tuple[Finding, float]]] = defaultdict(list)
    for f in findings:
        cat, pts = _weight(f)
        grouped[(cat, f.capability or f.evidence_id)].append((f, pts))

    permission_caps = {cap for (cat, cap) in grouped if cat == "permissions"}
    cat_totals: dict[str, float] = defaultdict(float)
    contributions: list[RiskContribution] = []
    component_points = 0.0

    for (cat, cap), items in sorted(grouped.items(), key=lambda kv: -max(p for _, p in kv[1])):
        items.sort(key=lambda fp: -fp[1])
        for idx, (f, pts) in enumerate(items):
            factor = 1.0 if idx == 0 else 0.25
            reason = "strongest evidence for this capability" if idx == 0 else "corroborating evidence (25% weight to avoid double counting)"
            if cat == "code_indicators" and cap in permission_caps:
                factor *= 0.5
                reason = "code confirms a capability already counted from permissions (50% weight)" + ("" if idx == 0 else "; corroborating")
            points = pts * factor
            if f.type == "component":
                allowed = max(0.0, 6 - component_points)
                points = min(points, allowed)
                component_points += points
                if points == 0 and pts > 0:
                    reason = "exported-component subtotal capped at 6 points"
            if cat == "permissions":
                capped = min(points, max(0.0, CAPABILITY_CAP - sum(c.points for c in contributions if c.category == cat and _cap_of(c, grouped) == cap)))
                if capped < points:
                    reason += f"; capability capped at {CAPABILITY_CAP}"
                points = capped
            contributions.append(RiskContribution(evidence_id=f.evidence_id, title=f.title, category=cat,
                                                  points=round(points, 2), reason=reason))
            cat_totals[cat] += points

    capped_totals = {}
    for cat, total in cat_totals.items():
        cap = CATEGORY_CAPS.get(cat, 10)
        capped_totals[cat] = round(min(total, cap), 2)
        if total > cap:
            ra.rationale.append(f"{cat.replace('_', ' ').title()} subtotal {total:.1f} capped at {cap}.")
    evidence = int(round(min(100.0, sum(capped_totals.values()))))

    ra.evidence_score = evidence
    ra.category_points = capped_totals
    ra.contributions = sorted([c for c in contributions if c.points > 0], key=lambda c: -c.points)
    ra.evidence_ids = [c.evidence_id for c in ra.contributions]

    strong = any(f.severity in ("high", "critical") and f.type in ("permission_combination", "code", "network", "dynamic", "identity", "scanner", "behaviour")
                 for f in findings)
    packer = any(f.capability == "packer" for f in static.findings)
    dyn_done = bool(dynamic and dynamic.status == "completed")
    # Only a real sandbox verdict counts here. VirusTotal's antivirus ratio is reputation, handled by the AV rule below.
    sandbox_score = dynamic.score if dyn_done and dynamic.provider != "VirusTotal" else None
    av_bad = dynamic.av_malicious if dyn_done and dynamic.av_malicious is not None else 0
    av_total = (dynamic.av_total or 0) if dyn_done else 0
    av_high = av_bad >= AV_HIGH_ENGINES or (av_bad >= 5 and av_total > 0 and av_bad / av_total >= 0.15)

    # 1) What the file's own weighted evidence says, on the documented bands.
    score, reason, notes = evidence, None, []
    if evidence >= THRESHOLD_HIGH and strong:
        ra.category = "High Risk"
    elif evidence >= THRESHOLD_HIGH:
        ra.category, ra.decided_by = "Suspicious", "held"
        score = THRESHOLD_HIGH - 1
    elif evidence >= THRESHOLD_SUSPICIOUS:
        ra.category = "Suspicious"
    elif static.artifact != "android_apk" and (packer or static.artifact in ("binary", "archive")
                                                  or any(r[0] == "Parse error" for r in static.file_details.get("summary", []))):
        ra.category, ra.decided_by = "Inconclusive", "incomplete"
        notes.append("The file is packed, could not be fully parsed, or is an opaque format, so a low score cannot be trusted without dynamic analysis.")
    elif static.artifact == "android_apk" and (packer or not static.dex_files):
        ra.category, ra.decided_by = "Inconclusive", "incomplete"
        notes.append("The app's code is packed/hidden (or no DEX code was found), so a low score cannot be trusted without deeper or dynamic analysis.")
    else:
        ra.category = "Low Risk Observed"

    # 2) External verdicts on this exact file may only RAISE the category. When they do, the score moves to that
    #    category's threshold and the reason is recorded; when the evidence already agrees, they are corroboration.
    external_high = None
    if sandbox_score is not None and sandbox_score >= 8:
        external_high = ("sandbox", f"an existing {dynamic.provider} sandbox report rated this sample {sandbox_score}/10")
    elif av_high:
        external_high = ("antivirus", f"{av_bad} of {av_total} antivirus engines flag this exact file (SHA-256 match)")
    if external_high and ra.category != "High Risk":
        ra.decided_by, reason = external_high
        ra.category, score = "High Risk", max(evidence, THRESHOLD_HIGH)
    elif external_high:
        notes.append(f"Corroborated: {external_high[1]}.")
    elif av_bad >= AV_SUSPICIOUS_ENGINES and ra.category in ("Low Risk Observed", "Inconclusive"):
        ra.decided_by, reason = "antivirus", f"{av_bad} of {av_total} antivirus engines flag this exact file"
        ra.category, score = "Suspicious", THRESHOLD_SUSPICIOUS
        notes.clear()  # the low-score caveat no longer applies
    if ra.decided_by == "held":
        ra.adjustment = (f"The evidence adds up to {evidence}/100, but no single strong indicator was found, "
                         f"so the result is held at Suspicious and the score is capped at {score}.")
    ra.rationale.extend(notes)

    if reason:
        level = "High Risk" if ra.category == "High Risk" else "at least Suspicious"
        ra.adjustment = (f"Escalated to {level} because {reason}."
                         + (f" The file's own evidence scored {evidence}/100, so the score is raised to the {score} threshold."
                            if score != evidence else ""))
    ra.score = score
    ra.rationale.insert(0, f"Evidence score {evidence}/100 from {len(ra.contributions)} weighted evidence items "
                           f"(High Risk >= {THRESHOLD_HIGH} with a strong indicator; Suspicious >= {THRESHOLD_SUSPICIOUS}).")
    if ra.adjustment:
        ra.rationale.insert(1, ra.adjustment)
    if not google_enabled:
        ra.rationale.append("Google Play cross-verification was off; identity evidence was not considered.")
    elif google is not None and google.status in ("no_matching_listing", "verification_unavailable", "inconclusive"):
        ra.rationale.append(f"Google Play result '{google.status}' adds no risk points (absence of a listing is not evidence of malware).")
    if dynamic is None or dynamic.status != "completed":
        ra.rationale.append("No dynamic (runtime) evidence was available; the assessment is based on static evidence only.")

    # Context notes (explanation only)
    genre = (google.candidate.genre.lower() if google_enabled and google and google.candidate and google.status == "exact_package_listing_found" else "")
    expected = EXPECTED_BY_GENRE.get(genre, set())
    if expected:
        caps_present = {f.capability for f in static.findings if f.type == "permission"}
        matched = sorted(caps_present & expected)
        if matched:
            ra.rationale.append(f"Context: the Play listing category is '{google.candidate.genre}', where {', '.join(matched)} capabilities are commonly expected. "
                                "Points are not reduced, because a listing does not prove this APK is the official build.")
    return ra


def _cap_of(contribution: RiskContribution, grouped) -> str:
    for (cat, cap), items in grouped.items():
        if any(f.evidence_id == contribution.evidence_id for f, _ in items):
            return cap
    return ""
