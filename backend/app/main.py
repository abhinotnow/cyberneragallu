"""FastAPI entry point (Owner: Developer 3).

Endpoints
  POST /api/analyze              multipart: file=<apk>, google_verification=true|false
  POST /api/reanalyze            json: {"analysis_id": "...", "google_verification": bool}
  GET  /api/analyze/{id}         status, stages, partial findings, final report
  GET  /api/report/{id}          structured report (?download=true for a file)
  GET  /api/icon/{sha256}        icon extracted from the APK
  GET  /api/health               backend + dependency status
"""
from __future__ import annotations

import hashlib
import logging
import threading
import re
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import ingest, cache, google_play, pipeline
from .config import settings
from .schemas import AnalyzeAccepted
from .static import mobsf_client
from .static.androguard_engine import ApkValidationError, quick_validate

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cyberneragallu")

@asynccontextmanager
async def lifespan(_app: FastAPI):
    removed = cache.purge_expired()
    log.info("startup: purged %d expired cache entries; MobSF configured=%s; LLM configured=%s; dynamic configured=%s",
             removed, settings.mobsf_configured, settings.llm_configured, settings.dynamic_configured)
    yield


app = FastAPI(title="Cyberneragallu APK Security Analyzer", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"])

APK_MIME = {"application/vnd.android.package-archive", "application/octet-stream", "application/zip",
            "application/x-zip-compressed", "application/java-archive", ""}


def _start(target, *args) -> None:
    threading.Thread(target=target, args=args, daemon=True).start()


@app.post("/api/analyze", response_model=AnalyzeAccepted, status_code=202)
async def analyze(file: UploadFile = File(...), google_verification: bool = Form(True), archive_password: str = Form("")):
    # Any file type is accepted: APKs go to the Android engine, everything else to the generic file engine.
    name = Path(file.filename or "upload.bin").name[:255] or "upload.bin"

    # The upload is held in memory and archives are opened in memory, so a malware sample never touches the disk
    # (host antivirus would otherwise quarantine it mid-analysis). Only Android APKs are written, because the
    # APK engines (Androguard / MobSF) read a file path.
    buf = bytearray()
    while chunk := await file.read(1024 * 1024):
        buf += chunk
        if len(buf) > settings.max_upload_bytes:
            raise HTTPException(413, f"File exceeds the {settings.max_upload_mb} MB upload limit.")
    if not buf:
        raise HTTPException(400, "The uploaded file is empty.")
    try:
        got = ingest.normalise(bytes(buf), name, archive_password[:200])
    except ingest.InputError as exc:
        raise HTTPException(400, f"Invalid input: {exc}")
    del buf
    data = got.data
    hashes = {"sha256": hashlib.sha256(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
              "md5": hashlib.md5(data).hexdigest(), "size": len(data)}
    payload: Path | bytes = data
    if got.is_apk:
        job_dir = settings.data_dir / "jobs" / uuid.uuid4().hex
        job_dir.mkdir(parents=True)
        apk_path = job_dir / "app.apk"  # never the user-supplied name on disk
        try:
            apk_path.write_bytes(data)
            quick_validate(apk_path)
        except ApkValidationError as exc:
            _cleanup(job_dir)
            raise HTTPException(400, f"Invalid input: {exc}")
        except OSError as exc:
            _cleanup(job_dir)
            if getattr(exc, "winerror", None) in (225, 226) or exc.errno == 22:
                raise HTTPException(422, "The computer's antivirus blocked this APK as malware while it was being saved for analysis. "
                                         "Upload it inside a password-protected ZIP (password 'infected'): archives are analysed in memory.")
            raise
        payload = apk_path
    name = got.analysed_name

    cache_hit = cache.load_static(hashes["sha256"]) is not None
    job = pipeline.new_job(google_verification and got.is_apk, "upload", hashes["sha256"], is_apk=got.is_apk)
    job.input_kind, job.input_note = got.input_kind, got.note
    _start(pipeline.run_upload_job, job.analysis_id, payload, name, hashes, got.is_apk, got.note)
    return AnalyzeAccepted(analysis_id=job.analysis_id, sha256=hashes["sha256"], google_verification_enabled=job.google_verification_enabled,
                           mode_label=job.mode_label, status=job.status, static_cache_hit=cache_hit)


def _report_stem(job) -> tuple[str, str]:
    """Safe file-name parts for downloads: package name for apps, sanitised file name for other files."""
    if job.app and job.app.package_name:
        return re.sub(r"[^A-Za-z0-9._-]", "_", job.app.package_name)[:80], ("google-on" if job.google_verification_enabled else "google-off")
    name = Path(job.app.name if job.app else "file").stem
    return (re.sub(r"[^A-Za-z0-9._-]", "_", name)[:40] or "file"), "file"


class ReanalyzeRequest(BaseModel):
    analysis_id: str | None = None
    sha256: str | None = None
    google_verification: bool


@app.post("/api/reanalyze", response_model=AnalyzeAccepted, status_code=202)
def reanalyze(req: ReanalyzeRequest):
    sha = req.sha256
    if req.analysis_id:
        prev = pipeline.get_job(req.analysis_id)
        if not prev:
            raise HTTPException(404, "Analysis not found.")
        sha = prev.sha256
    if not sha or not cache.SHA_RE.match(sha):
        raise HTTPException(400, "Provide a valid analysis_id or sha256.")
    if cache.load_static(sha) is None:
        raise HTTPException(409, "No cached static analysis for this APK. Please upload the APK again.")
    job = pipeline.new_job(req.google_verification, "reanalysis", sha)
    _start(pipeline.run_reanalysis_job, job.analysis_id)
    return AnalyzeAccepted(analysis_id=job.analysis_id, sha256=sha, google_verification_enabled=req.google_verification,
                           mode_label=job.mode_label, status=job.status, static_cache_hit=True)


@app.get("/api/analyze/{analysis_id}")
def analysis_status(analysis_id: str):
    job = pipeline.get_job(analysis_id)
    if not job:
        raise HTTPException(404, "Analysis not found.")
    return job


@app.get("/api/report/{analysis_id}")
def report(analysis_id: str, download: bool = False):
    job = pipeline.get_job(analysis_id)
    if not job:
        raise HTTPException(404, "Analysis not found.")
    if job.status not in ("completed", "failed"):
        raise HTTPException(409, f"Analysis is still {job.status}.")
    headers = {}
    if download:
        pkg, mode = _report_stem(job)
        headers["Content-Disposition"] = f'attachment; filename="cyberneragallu-report-{pkg}-{mode}-{analysis_id[:8]}.json"'
    return JSONResponse(content=job.model_dump(mode="json"), headers=headers)


@app.get("/api/report/{analysis_id}/pdf")
def report_pdf(analysis_id: str):
    from fastapi.responses import Response

    from .pdf_report import build_pdf
    job = pipeline.get_job(analysis_id)
    if not job:
        raise HTTPException(404, "Analysis not found.")
    if job.status not in ("completed", "failed"):
        raise HTTPException(409, f"Analysis is still {job.status}.")
    pkg, mode = _report_stem(job)
    return Response(build_pdf(job), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="cyberneragallu-report-{pkg}-{mode}-{analysis_id[:8]}.pdf"'})


@app.get("/api/icon/{sha256}")
def icon(sha256: str):
    path = cache.icon_path(sha256)
    if not path:
        raise HTTPException(404, "No icon available.")
    return FileResponse(path, media_type="image/webp" if path.suffix == ".webp" else "image/png",
                        headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff"})


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "version": app.version,
        "dependencies": {
            "static_engine": {"androguard": "available", "mobsf_configured": settings.mobsf_configured,
                              "mobsf_reachable": mobsf_client.is_reachable() if settings.mobsf_configured else False},
            "google_play": {"library_available": google_play.LIBRARY_AVAILABLE, "timeout_s": settings.google_play_timeout,
                            "force_fail_test_mode": settings.google_play_force_fail},
            "dynamic": {"configured": settings.dynamic_configured, "providers": [n for n, k in (("VirusTotal", settings.virustotal_api_key),
                        ("Hybrid Analysis", settings.hybrid_analysis_api_key), ("Hatching Triage", settings.triage_api_key)) if k]},
            "llm": {"provider": settings.llm_provider, "model": settings.llm_model, "configured": settings.llm_configured,
                    "multimodal": settings.llm_multimodal},
        },
        "limits": {"max_upload_mb": settings.max_upload_mb, "cache_ttl_hours": settings.cache_ttl_hours},
    }


def _cleanup(job_dir: Path) -> None:
    for f in job_dir.glob("*"):
        f.unlink(missing_ok=True)
    job_dir.rmdir()


# Serve the built frontend (frontend/dist) on the same port when present.
_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _DIST.exists():
    app.mount("/", StaticFiles(directory=_DIST, html=True), name="frontend")
