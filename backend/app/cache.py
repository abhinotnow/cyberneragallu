"""SHA-256 keyed cache for static analysis results and extracted icons (Owner: Developer 3).

Only static results are cached. Reports are never reused across modes: each
analysis request creates a new analysis_id and a fresh report.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

from .config import settings
from .schemas import AnalysisResult, AppInfo, StaticAnalysis

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
STATIC_DIR = settings.data_dir / "cache" / "static"
ICON_DIR = settings.data_dir / "cache" / "icons"
REPORT_DIR = settings.data_dir / "reports"


def _static_path(sha256: str) -> Path:
    if not SHA_RE.match(sha256):
        raise ValueError("invalid sha256")
    return STATIC_DIR / f"{sha256}.json"


def load_static(sha256: str) -> Optional[tuple[AppInfo, StaticAnalysis, str]]:
    path = _static_path(sha256)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("cache_version") != settings.static_cache_version:
            return None
        if data.get("mobsf_configured") != settings.mobsf_configured:
            return None  # engine configuration changed; recompute
        app = AppInfo.model_validate(data["app"])
        static = StaticAnalysis.model_validate(data["static"])
        if static.status != "completed":
            return None
        return app, static, data.get("saved_at", "")
    except Exception:
        return None


def save_static(app: AppInfo, static: StaticAnalysis) -> None:
    path = _static_path(app.sha256)
    payload = {
        "cache_version": settings.static_cache_version,
        "mobsf_configured": settings.mobsf_configured,
        "saved_at": static.analysed_at,
        "app": app.model_dump(),
        "static": static.model_dump(),
    }
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    tmp.replace(path)


def save_icon(sha256: str, data: bytes, ext: str) -> None:
    if not SHA_RE.match(sha256) or ext not in {"png", "webp"}:
        return
    (ICON_DIR / f"{sha256}.{ext}").write_bytes(data)


def icon_path(sha256: str) -> Optional[Path]:
    if not SHA_RE.match(sha256):
        return None
    for ext in ("png", "webp"):
        p = ICON_DIR / f"{sha256}.{ext}"
        if p.exists():
            return p
    return None


def save_report(result: AnalysisResult) -> None:
    path = REPORT_DIR / f"{result.analysis_id}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(result.model_dump_json(), encoding="utf-8")
    tmp.replace(path)


def load_report(analysis_id: str) -> Optional[AnalysisResult]:
    if not re.match(r"^[0-9a-f]{32}$", analysis_id):
        return None
    path = REPORT_DIR / f"{analysis_id}.json"
    if not path.exists():
        return None
    try:
        return AnalysisResult.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def purge_expired() -> int:
    """Delete cache entries and reports older than CACHE_TTL_HOURS. Returns count removed."""
    cutoff = time.time() - settings.cache_ttl_hours * 3600
    removed = 0
    for folder in (STATIC_DIR, ICON_DIR, REPORT_DIR):
        for p in folder.glob("*"):
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink(missing_ok=True)
                removed += 1
    jobs = settings.data_dir / "jobs"
    for d in jobs.glob("*"):
        if d.is_dir() and d.stat().st_mtime < time.time() - 3600:
            for f in d.glob("*"):
                f.unlink(missing_ok=True)
            d.rmdir()
            removed += 1
    return removed
