"""Analysis pipeline orchestration (Owner: Developer 3).

APK -> validation -> static (cached by SHA-256) -> [Google Play (ON only) || dynamic lookup]
    -> risk evaluation -> LLM / deterministic report.
Each request gets its own analysis_id and its own report; only static results are reused.
"""
from __future__ import annotations

import concurrent.futures
import logging
import shutil
import threading
import uuid
from pathlib import Path
from typing import Callable, Optional

from . import cache, dynamic, google_play, llm, risk
from .config import settings
from .schemas import MODE_LABEL_FILE, MODE_LABEL_OFF, MODE_LABEL_ON, AnalysisResult, AppInfo, Stage, StaticAnalysis, utcnow
from .static.androguard_engine import ApkValidationError, extract_icon, extract_identity, parse_apk
from .static.engine import run_static_analysis

log = logging.getLogger(__name__)

STAGE_DEFS = [
    ("validation", "File validation"),
    ("static_analysis", "Static analysis"),
    ("google_verification", "Google Play cross-verification"),
    ("dynamic_analysis", "Dynamic analysis evidence"),
    ("risk_evaluation", "Risk evaluation"),
    ("report_generation", "Report generation"),
]

JOBS: dict[str, AnalysisResult] = {}
_LOCK = threading.RLock()
_PARALLEL = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="stage")


def new_job(google_enabled: bool, source: str, sha256: str = "", is_apk: bool = True) -> AnalysisResult:
    google_enabled = google_enabled and is_apk
    job = AnalysisResult(
        analysis_id=uuid.uuid4().hex,
        sha256=sha256,
        google_verification_enabled=google_enabled,
        mode_label=(MODE_LABEL_ON if google_enabled else MODE_LABEL_OFF) if is_apk else MODE_LABEL_FILE,
        source=source,  # type: ignore[arg-type]
        stages=[Stage(key=k, label=l) for k, l in STAGE_DEFS],
    )
    if not google_enabled:
        job.google_play = google_play.skipped()
    with _LOCK:
        JOBS[job.analysis_id] = job
    return job


def get_job(analysis_id: str) -> Optional[AnalysisResult]:
    with _LOCK:
        job = JOBS.get(analysis_id)
        if job is not None:
            return job.model_copy(deep=True)
    return cache.load_report(analysis_id)


def _stage(job: AnalysisResult, key: str, status: str, detail: str = "") -> None:
    with _LOCK:
        for s in job.stages:
            if s.key == key:
                s.status = status  # type: ignore[assignment]
                if detail:
                    s.detail = detail
                if status == "running":
                    s.started_at = utcnow()
                elif status in ("completed", "skipped", "failed"):
                    s.finished_at = utcnow()
                    if s.started_at is None:
                        s.started_at = s.finished_at


def _set(job: AnalysisResult, fn: Callable[[AnalysisResult], None]) -> None:
    with _LOCK:
        fn(job)


def _fail(job: AnalysisResult, stage_key: str, message: str) -> None:
    _stage(job, stage_key, "failed", message)
    with _LOCK:
        for s in job.stages:
            if s.status == "pending":
                s.status = "skipped"
                s.detail = "Not run because an earlier stage failed."
        job.status = "failed"
        job.error = message
        job.completed_at = utcnow()
    cache.save_report(job)


def run_upload_job(job_id: str, apk_path, file_name: str, hashes: dict, is_apk: bool = True, note: str = "") -> None:
    """apk_path: a Path for Android APKs; the raw bytes (never written to disk) for every other file."""
    job = JOBS[job_id]
    _set(job, lambda j: setattr(j, "status", "running"))
    try:
        cached = cache.load_static(hashes["sha256"])
        if not is_apk:
            _run_file_job(job, apk_path, file_name, hashes, note, cached)
            return
        # 1. validation ---------------------------------------------------
        _stage(job, "validation", "running")
        if cached:
            app, static, saved_at = cached
            _stage(job, "validation", "completed", "Valid APK archive; SHA-256 matches a previously analysed APK.")
        else:
            try:
                apk = parse_apk(apk_path)
            except ApkValidationError as exc:
                _fail(job, "validation", str(exc))
                return
            app = extract_identity(apk, hashes["sha256"], hashes["sha1"], hashes["md5"], hashes["size"], file_name)
            _stage(job, "validation", "completed", f"Valid APK: {app.package_name}")

        # 2. static -------------------------------------------------------
        _stage(job, "static_analysis", "running")
        if cached:
            static.cached = True
            _stage(job, "static_analysis", "completed",
                   f"Reused cached static analysis from {saved_at} (previously analysed; engine: {static.engine}).")
        else:
            static = run_static_analysis(apk, apk_path, file_name)
            icon = extract_icon(apk)
            if icon:
                cache.save_icon(app.sha256, *icon)
            app.icon_available = bool(icon)
            cache.save_static(app, static)
            _stage(job, "static_analysis", "completed",
                   f"{len(static.findings)} findings from {static.engine}; {len(static.permissions)} permissions inspected.")
        _finish_common(job, app, static)
    except Exception as exc:  # last-resort guard: never leave a job hanging
        log.exception("pipeline crashed")
        running = next((s.key for s in job.stages if s.status == "running"), "report_generation")
        _fail(job, running, f"Internal error: {type(exc).__name__}: {str(exc)[:200]}")
    finally:
        if isinstance(apk_path, Path):
            shutil.rmtree(apk_path.parent, ignore_errors=True)  # uploaded APK is deleted after analysis


def _run_file_job(job: AnalysisResult, data: bytes, file_name: str, hashes: dict, note: str, cached) -> None:
    """Generic (non-APK) file: format detection + format-specific static analysis, then the shared steps."""
    from . import filescan
    _stage(job, "validation", "running")
    if cached and not cached[1].engine.startswith(filescan.ENGINE_ID):
        cached = None  # produced by an older rule set
    if cached:
        app, static, saved_at = cached
        static.cached = True
        filescan.refresh_name_findings(app, static, file_name)
        _stage(job, "validation", "completed", f"{app.file_type or 'File'}; SHA-256 matches a previously analysed file.")
        _stage(job, "static_analysis", "completed", f"Reused cached static analysis from {saved_at} (previously analysed; engine: {static.engine}).")
    else:
        artifact, label = filescan.detect(data, file_name)
        _stage(job, "validation", "completed", f"Detected format: {label}")
        _stage(job, "static_analysis", "running")
        app, static = filescan.analyse(data, file_name, hashes, note)
        cache.save_static(app, static)
        _stage(job, "static_analysis", "completed", f"{len(static.findings)} findings from {static.engine}.")
    _finish_common(job, app, static)


def run_reanalysis_job(job_id: str) -> None:
    job = JOBS[job_id]
    _set(job, lambda j: setattr(j, "status", "running"))
    try:
        cached = cache.load_static(job.sha256)
        if not cached:
            _fail(job, "validation", "Cached static analysis expired. Please upload the APK again.")
            return
        app, static, saved_at = cached
        static.cached = True
        _stage(job, "validation", "completed", "Re-analysis of a previously validated file (identified by SHA-256).")
        _stage(job, "static_analysis", "completed", f"Reused cached static analysis from {saved_at} (previously analysed; engine: {static.engine}).")
        _finish_common(job, app, static)
    except Exception as exc:
        log.exception("reanalysis crashed")
        _fail(job, "report_generation", f"Internal error: {type(exc).__name__}: {str(exc)[:200]}")


def _finish_common(job: AnalysisResult, app: AppInfo, static: StaticAnalysis) -> None:
    app.icon_url = f"/api/icon/{app.sha256}" if cache.icon_path(app.sha256) else None
    app.icon_available = bool(app.icon_url)
    _set(job, lambda j: (setattr(j, "app", app), setattr(j, "static_analysis", static), setattr(j, "sha256", app.sha256)))

    # 3 + 4. Google (ON only) and dynamic lookup in parallel ---------------
    futures = {}
    if static.artifact != "android_apk":
        def as_file(j: AnalysisResult) -> None:
            j.google_verification_enabled = False
            j.mode_label = MODE_LABEL_FILE
            j.google_play = google_play.skipped("Not applicable: Google Play verification only applies to Android apps. No Google services were contacted.")
        _set(job, as_file)
        _stage(job, "google_verification", "skipped", "Not applicable: Google Play verification only applies to Android apps.")
    elif job.google_verification_enabled:
        _stage(job, "google_verification", "running")
        futures["google"] = _PARALLEL.submit(
            google_play.verify_google_play, app.package_name, app.name, static.certificate.subject, app.icon_available)
    else:
        _stage(job, "google_verification", "skipped", "Turned off by the user: no Google Play requests were made.")
    _stage(job, "dynamic_analysis", "running")
    futures["dynamic"] = _PARALLEL.submit(dynamic.run_dynamic_lookup, app.sha256)

    if "google" in futures:
        try:
            gp = futures["google"].result(timeout=settings.google_play_timeout * 3 + 10)
        except Exception as exc:
            gp = google_play.GooglePlayVerification(status="verification_unavailable", message=f"Google Play verification unavailable: {exc}",
                                                    limitations=list(google_play.BASE_LIMITATIONS))
        _set(job, lambda j: setattr(j, "google_play", gp))
        _stage(job, "google_verification", "completed", f"{gp.status.replace('_', ' ')}: {gp.message}"[:300])
    try:
        dyn = futures["dynamic"].result(timeout=settings.dynamic_timeout * 3 + 10)
    except Exception as exc:
        dyn = dynamic.DynamicAnalysis(status="unavailable", message=f"{dynamic.NOT_PERFORMED} Lookup error: {exc}")
    _set(job, lambda j: setattr(j, "dynamic_analysis", dyn))
    _stage(job, "dynamic_analysis", "completed" if dyn.status == "completed" else "skipped", dyn.message)

    # 5. risk -----------------------------------------------------------
    _stage(job, "risk_evaluation", "running")
    ra = risk.evaluate(static, dyn, job.google_play, job.google_verification_enabled)
    _set(job, lambda j: setattr(j, "risk_assessment", ra))
    _stage(job, "risk_evaluation", "completed", f"{ra.category} ({ra.score}/100)")

    # 6. report ---------------------------------------------------------
    _stage(job, "report_generation", "running")
    with _LOCK:
        snapshot = job.model_copy(deep=True)
    base = llm.build_base_report(snapshot)
    ai = settings.llm_configured

    # The report is complete as soon as the rule-based version exists (about a second); the AI explanation is
    # written afterwards and replaces it, so a slow or overloaded LLM never keeps the user waiting.
    def finish(j: AnalysisResult) -> None:
        j.report = base
        j.status = "completed"
        j.completed_at = utcnow()
        j.ai_status = "pending" if ai else "not_configured"

    _set(job, finish)
    _stage(job, "report_generation", "completed",
           "Rule-based report ready; the AI explanation is being written in the background." if ai else "Deterministic report generated (AI explanation not configured).")
    with _LOCK:
        cache.save_report(job)
    if not ai:
        return
    report = llm.generate_ai_report(snapshot, base)

    def upgrade(j: AnalysisResult) -> None:
        j.report = report
        j.google_play = snapshot.google_play  # may carry the icon assessment
        j.ai_status = "completed" if report.generated_by == "llm" else "failed"

    _set(job, upgrade)
    _stage(job, "report_generation", "completed",
           f"AI-assisted explanation generated ({report.llm_model})." if report.generated_by == "llm" else "AI explanation unavailable; rule-based report kept.")
    with _LOCK:
        cache.save_report(job)
