"""Static analysis orchestrator (Owner: Developer 1).

Androguard always runs; MobSF findings are merged when MobSF is configured and
reachable. If MobSF fails or times out, the Androguard result stands on its own.
"""
from __future__ import annotations

import logging
from pathlib import Path

from ..config import settings
from ..schemas import StaticAnalysis
from . import mobsf_client
from .androguard_engine import analyse, assign_ids

log = logging.getLogger(__name__)


def run_static_analysis(apk, apk_path: Path, file_name: str) -> StaticAnalysis:
    result = analyse(apk)
    if not settings.mobsf_configured:
        result.engine_notes.append("MobSF not configured (MOBSF_URL / MOBSF_API_KEY); Androguard engine used.")
        return result

    result.engines_attempted.append("mobsf")
    try:
        report = mobsf_client.run_scan(apk_path, file_name)
        extra = mobsf_client.normalise(report)
    except Exception as exc:  # MobSF must never break the core pipeline
        log.warning("MobSF failed: %s", exc)
        result.engine_notes.append(f"MobSF unavailable, Androguard results used: {str(exc)[:200]}")
        return result

    result.engine = "mobsf+androguard"
    result.findings = assign_ids(result.findings + extra["findings"])
    result.urls = sorted(set(result.urls) | set(extra["urls"]))[:200]
    result.domains = sorted(set(result.domains) | set(extra["domains"]))[:150]
    score = extra["meta"].get("security_score")
    result.engine_notes.append("MobSF static scan merged." + (f" MobSF security score: {score}/100." if score is not None else ""))
    return result
