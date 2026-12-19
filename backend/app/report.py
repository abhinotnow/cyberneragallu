"""Deterministic (rule-based) report. Always built; used as-is when the LLM is
unavailable and as the factual backbone when the LLM succeeds. (Owner: Developer 3)
"""
from __future__ import annotations

from .config import settings
from .schemas import (
    AnalysisResult,
    EvidenceStatement,
    NonTechnicalReport,
    Report,
    TechnicalReport,
)

CAPABILITY_PHRASES = {
    "sms": "read or send SMS messages",
    "calls": "access or place phone calls",
    "contacts": "read your contacts or accounts",
    "location": "access your location",
    "camera_mic": "use the camera or microphone",
    "storage": "access files on shared storage",
    "accessibility": "control the screen through accessibility services",
    "overlay": "draw over other apps",
    "device_admin": "request device-administrator rights",
    "install_packages": "install other apps",
    "notifications": "read your notifications",
    "persistence": "start automatically at boot",
    "app_inventory": "see which apps are installed or used",
    "device_identity": "read device and SIM identifiers",
    "calendar": "access your calendar",
    "sensors": "read sensor data",
    "system": "change system settings",
}

HEADLINES = {
    "High Risk": "High risk observed: this APK shows several strong warning signs.",
    "Suspicious": "Suspicious: this APK requests capabilities that deserve caution.",
    "Low Risk Observed": "Low risk observed: no strong warning signs were found in the checks performed.",
    "Inconclusive": "Inconclusive: the available checks could not reach a reliable conclusion.",
}


FILE_HEADLINES = {
    "High Risk": "High risk observed: this file shows several strong warning signs.",
    "Suspicious": "Suspicious: this file contains capabilities that deserve caution.",
    "Low Risk Observed": "Low risk observed: no strong warning signs were found in the checks performed.",
    "Inconclusive": "Inconclusive: the available checks could not reach a reliable conclusion.",
}


def _headline(result: AnalysisResult, cat: str) -> str:
    """Headline that names what actually decided the category (evidence, antivirus reputation, sandbox, or a hold)."""
    ra, dyn = result.risk_assessment, result.dynamic_analysis
    noun = "file" if _is_file(result) else "APK"
    by = ra.decided_by if ra else "evidence"
    if by == "antivirus" and dyn and dyn.av_total:
        fam = f" (family: {dyn.family[0]})" if dyn.family else ""
        if cat == "High Risk":
            return f"High risk: {dyn.av_malicious} of {dyn.av_total} antivirus engines identify this exact {noun} as malicious{fam}."
        return f"Suspicious: {dyn.av_malicious} of {dyn.av_total} antivirus engines flag this exact {noun}{fam}."
    if by == "sandbox" and dyn:
        return f"High risk: an existing {dyn.provider} sandbox analysis rated this {noun} {dyn.score}/10."
    if by == "held":
        return f"Suspicious: many warning signs add up, but none is strong enough on its own to call this {noun} high risk."
    return (FILE_HEADLINES if _is_file(result) else HEADLINES)[cat]


def _score_sentence(ra) -> str:
    if not ra:
        return "No risk score could be computed."
    base = f"Its risk score is {ra.score}/100 ({ra.category})"
    return base + (f". {ra.adjustment}" if ra.adjustment else ".")


def _is_file(result: AnalysisResult) -> bool:
    return bool(result.static_analysis and result.static_analysis.artifact != "android_apk")


def _file_limitations(result: AnalysisResult) -> list[str]:
    out = [
        "Static analysis shows what a file is capable of, not what it actually does when it runs.",
        "Indicators are matched on readable strings, imports and structure; packed, encrypted or heavily obfuscated files can hide their real behaviour.",
        "Strings and library functions can come from bundled third-party code rather than from malicious intent.",
        "A low-risk result is not a guarantee of safety, and a warning is not proof of malicious intent.",
        "MobSF only analyses mobile apps; this file was analysed with the built-in format parsers (pefile, pyelftools, oletools, PDF/script scanners).",
    ]
    dyn = result.dynamic_analysis
    if not dyn or dyn.status != "completed":
        out.append("No runtime (dynamic) behaviour was observed for this file.")
    out.append("Google Play verification does not apply to files that are not Android apps.")
    return out


def _file_recommendations(result: AnalysisResult) -> list[str]:
    ra = result.risk_assessment
    cat = ra.category if ra else "Inconclusive"
    st = result.static_analysis
    caps = {(f.capability or "") for f in (st.findings if st else [])}
    rec: list[str] = []
    if cat == "High Risk":
        rec.append("Do not open or run this file. Delete it, or keep it only in an isolated analysis environment.")
        rec.append("If it was already run: disconnect the device from the network, run a full scan with up-to-date antivirus, and change passwords from a clean device.")
    elif cat == "Suspicious":
        rec.append("Do not run or open this file unless you fully trust its source; scan it with up-to-date antivirus first.")
    elif cat == "Inconclusive":
        rec.append("Treat this file with caution: the checks could not reach a reliable conclusion (it may be packed or encrypted).")
    else:
        rec.append("No strong warning signs were found, but this is not a guarantee. Keep antivirus protection enabled.")
    if any(c.startswith("office:") for c in caps):
        rec.append("Never click 'Enable Content' or 'Enable Macros' in documents from unknown senders.")
    if any(c.startswith("pdf:") for c in caps):
        rec.append("Open PDFs from unknown sources in a viewer with JavaScript disabled, or in a browser's built-in viewer.")
    if "disguise:name" in caps:
        rec.append("The file name hides its real type; show file extensions in your file manager to spot such tricks.")
    if any(c.startswith("rule:persist") for c in caps):
        rec.append("If it was run, check startup entries (scheduled tasks, Run keys, cron jobs, services) for anything you do not recognise.")
    rec.append("Only open files from sources you trust.")
    return rec[:7]


def _capabilities(result: AnalysisResult) -> list[str]:
    caps = []
    for p in result.static_analysis.permissions if result.static_analysis else []:
        if p.sensitive and p.capability in CAPABILITY_PHRASES and p.capability not in caps:
            caps.append(p.capability)
    return caps


def limitations(result: AnalysisResult) -> list[str]:
    if _is_file(result):
        return _file_limitations(result)
    out = [
        "Static analysis shows what an app is capable of, not what it actually does when it runs.",
        "Code references can come from bundled third-party libraries rather than the developer's own code.",
        "Apps with heavy obfuscation or packing need more sophisticated analysis than performed here.",
        "A low-risk result is not a guarantee of safety, and a warning is not proof of malicious intent.",
    ]
    st = result.static_analysis
    if st and not settings.mobsf_configured:
        out.append("MobSF deep scanning was not configured; findings come from the Androguard engine (manifest, certificate and DEX string indicators).")
    elif st and st.engine == "androguard":
        out.append("MobSF was configured but unavailable for this scan; findings come from the Androguard engine.")
    dyn = result.dynamic_analysis
    if not dyn or dyn.status != "completed":
        out.append("No runtime (dynamic) behaviour was observed for this APK.")
    if result.google_verification_enabled:
        out.extend(result.google_play.limitations)
    else:
        out.append("The app's identity was not compared with Google Play (verification was turned off).")
    seen, uniq = set(), []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


def not_performed(result: AnalysisResult) -> list[str]:
    out = []
    dyn = result.dynamic_analysis
    if not dyn or dyn.status != "completed":
        out.append(dyn.message if dyn else "Dynamic analysis was not performed for this scan.")
    if _is_file(result):
        out.append("Google Play cross-verification: not applicable (the file is not an Android app).")
        return out
    if not result.google_verification_enabled:
        out.append("Google Play cross-verification was turned off for this analysis.")
    elif result.google_play.status == "verification_unavailable":
        out.append("Google Play cross-verification was attempted but unavailable: " + result.google_play.message)
    if not settings.mobsf_configured:
        out.append("MobSF deep static scan (not configured; Androguard engine used instead).")
    return out


def recommendations(result: AnalysisResult) -> list[str]:
    if _is_file(result):
        return _file_recommendations(result)
    ra = result.risk_assessment
    cat = ra.category if ra else "Inconclusive"
    caps = set(_capabilities(result))
    rec: list[str] = []
    if cat == "High Risk":
        rec.append("Do not install this APK. If it is already installed, uninstall it and change passwords you used on this device.")
    elif cat == "Suspicious":
        rec.append("Install only if you fully trust where this file came from, and deny any permission the app does not clearly need.")
    elif cat == "Inconclusive":
        rec.append("Treat this APK with caution: the checks could not reach a reliable conclusion.")
    else:
        rec.append("No strong warning signs were found, but this is not a guarantee. Keep Google Play Protect enabled.")
    gp = result.google_play
    if result.google_verification_enabled and gp.status == "possible_brand_impersonation" and gp.candidate:
        rec.append(f'If you want "{gp.candidate.title}", install it from its official Google Play listing instead of this file: {gp.candidate.url}')
    if result.google_verification_enabled and gp.status == "exact_package_listing_found" and gp.candidate:
        rec.append(f"A Google Play listing exists for this package; installing from Google Play is safer than sideloading: {gp.candidate.url}")
    if "sms" in caps:
        rec.append("Do not grant SMS access unless this is your messaging app: SMS access exposes one-time banking codes.")
    if "accessibility" in caps:
        rec.append("Never enable this app as an Accessibility service unless you know exactly why it needs it.")
    if "overlay" in caps:
        rec.append("Be wary of login screens that suddenly appear on top of other apps.")
    if "device_admin" in caps:
        rec.append("Do not grant device-administrator rights; they can block uninstallation.")
    st = result.static_analysis
    if st and (st.application_flags.get("debuggable") or st.certificate.debug_certificate):
        rec.append("This looks like a test or modified build. Prefer the developer's official release.")
    rec.append("Only install apps from sources you trust.")
    return rec[:7]


def build_deterministic(result: AnalysisResult) -> Report:
    app = result.app
    st = result.static_analysis
    ra = result.risk_assessment
    cat = ra.category if ra else "Inconclusive"
    findings = {f.evidence_id: f for f in (st.findings if st else [])}
    if result.dynamic_analysis:
        findings.update({f.evidence_id: f for f in result.dynamic_analysis.findings})
    if result.google_verification_enabled:
        findings.update({f.evidence_id: f for f in result.google_play.findings})

    gp = result.google_play
    if _is_file(result):
        name = app.name or "This file"
        beh = sorted([f for f in findings.values() if f.type == "behaviour" and not (f.capability or "").startswith("combo:")],
                     key=lambda f: -(f.weight or 0))
        label = app.file_type or "file"
        does = (f"Format: {label}. "
                + ("Its contents indicate it can: " + "; ".join(f.title.lower() for f in beh[:6]) + "." if beh
                   else "No specific behaviour indicators were found in its contents"
                        + ("; it is packed or encrypted, which hides its behaviour from static analysis." if any(
                            f.capability == "packer" for f in (st.findings if st else [])) else ".")))
    else:
        caps = _capabilities(result)
        name = app.name or app.package_name or "This app"
        does = (f"Based on its permissions, {name} can " + ", ".join(CAPABILITY_PHRASES[c] for c in caps[:6]) + "."
                if caps else f"{name} requests no sensitive permissions.")
        if result.google_verification_enabled and gp.candidate and gp.status == "exact_package_listing_found":
            does += f' Its Google Play listing describes it as a {gp.candidate.genre or "listed"} app by {gp.candidate.developer or "an unknown developer"}.'

    concerns = []
    for c in (ra.contributions if ra else [])[:5]:
        f = findings.get(c.evidence_id)
        if f:
            concerns.append(EvidenceStatement(text=f"{f.title}: {f.description}", evidence_ids=[f.evidence_id]))

    n_findings = len(findings)
    if _is_file(result):
        summary = (f"{name} ({app.file_type or 'file'}) was analysed with the {st.engine if st else 'static'} engine "
                   f"and produced {n_findings} findings. " + _score_sentence(ra))
    else:
        summary = (f"{name} ({app.package_name}) was checked with the {st.engine if st else 'static'} engine"
                   f"{' and compared with Google Play' if result.google_verification_enabled else ''}, "
                   f"producing {n_findings} findings. " + _score_sentence(ra))

    tech_points = []
    for f in sorted(findings.values(), key=lambda f: ["critical", "high", "medium", "low", "info"].index(f.severity)):
        if f.severity in ("critical", "high", "medium"):
            ev = f"; {f.technical_evidence[0]}" if f.technical_evidence else ""
            tech_points.append(EvidenceStatement(text=f"[{f.severity.upper()}] {f.title}{ev}", evidence_ids=[f.evidence_id]))
    exported = sum(1 for c in (st.components if st else []) if c.exported)
    if _is_file(result):
        rows = (st.file_details or {}).get("summary", [])
        tech_summary = (f"Engine: {st.engine}. " + "; ".join(f"{k}: {v}" for k, v in rows[:8])
                        + f". {len(st.urls)} URLs, {len(st.ip_addresses)} hardcoded IPs. Risk score {ra.score if ra else 0}/100 ({cat})."
                        + (f" {ra.adjustment}" if ra and ra.adjustment else ""))
    else:
        tech_summary = (
            f"Engine: {st.engine if st else 'n/a'}. {len(st.permissions) if st else 0} permissions "
            f"({sum(1 for p in st.permissions if p.sensitive) if st else 0} sensitive), {exported} exported components, "
            f"signature schemes: {', '.join(st.certificate.schemes) if st and st.certificate.schemes else 'none'}, "
            f"{len(st.urls) if st else 0} URLs, {len(st.ip_addresses) if st else 0} hardcoded IPs. "
            f"Risk score {ra.score if ra else 0}/100 ({cat})."
            + (f" {ra.adjustment}" if ra and ra.adjustment else "")
        )

    return Report(
        generated_by="deterministic",
        non_technical=NonTechnicalReport(
            headline=_headline(result, cat),
            summary=summary,
            what_the_app_appears_to_do=does,
            key_concerns=concerns,
            recommendations=recommendations(result),
            not_performed=not_performed(result),
            identity_summary=gp.message if result.google_verification_enabled else None,
        ),
        technical=TechnicalReport(summary=tech_summary, points=tech_points[:20]),
        limitations=limitations(result),
    )
