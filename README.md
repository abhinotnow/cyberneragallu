# CUDA CARTEL: AI-Assisted Android APK Security Analyzer

Theme: **Cybersecurity (Anomaly Detection)**. Team: Pranav Raj, Abhinav, Prathik, Darshitha.

```
APK upload → validation → static analysis (Androguard, + MobSF when configured, cached by SHA-256)
           → [Google Play cross-verification (toggle ON only)  ||  dynamic evidence lookup (VirusTotal → Hybrid Analysis → Triage, by hash)]
           → transparent risk engine → LLM explanation (or deterministic fallback) → report (Simple + Technical)
```

What we contribute is the **correlation and presentation of evidence**: explainable warnings, contextual risk,
and optional Google Play identity comparison. We did not invent static or dynamic malware analysis.

## Integration status (be honest in the demo)

| Component | Status |
|---|---|
| Static analysis: Androguard (manifest, permissions, components, certificate, DEX indicators, URLs/IPs, packers) | ✅ working, tested |
| Static analysis: MobSF REST (`/api/v1/upload` → `/scan` → `/report_json`) merged on top | ✅ working, tested against MobSF in Docker (port 8008). Switches on when `MOBSF_URL` + `MOBSF_API_KEY` are set |
| Google Play cross-verification ON/OFF | ✅ working, tested offline + live against play.google.com |
| Risk engine (documented weights, caps, de-duplication) | ✅ working, tested |
| LLM explanation (Gemini or Claude, JSON-schema output, evidence-ID validation, multimodal icon comparison) | ✅ working live with Gemini, both modes; Claude path mock-tested only. **Non-blocking**: the rule-based report is shown about 1 s after upload and the AI explanation replaces it when ready. Gemini gets a total time budget (`LLM_TIMEOUT`), low thinking (`LLM_THINKING`), and switches to `LLM_FALLBACK_MODELS` (default `gemini-3.1-flash-lite`) on quota errors, overload or slowness. Free-tier keys allow only 20 requests/day per model and are often overloaded |
| Dynamic analysis (existing-report lookup by SHA-256 on VirusTotal, Hybrid Analysis, Triage; first with a report wins; APK never uploaded) | ✅ VirusTotal tested live; Hybrid Analysis / Triage mock-tested only. Shows "Dynamic analysis was not performed for this scan." |
| React UI (upload, toggle, real stage progress, Simple/Technical views, side-by-side icons, JSON download, toggle-and-reanalyse) | ✅ working, checked in browser |
| Any-file static analysis (ELF, Windows PE, Mach-O, DEX, scripts, PDF, Office macros/templates, JAR, archives) with behaviour rules, packing/disguise checks and file-structure tables | ✅ working, tested (unit tests + a real MalwareBazaar Mirai downloader for MIPS) |
| Docker image / compose | ⚠️ written, not built |

Full results: [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md). Scoring rules: [docs/RISK_SCORING.md](docs/RISK_SCORING.md).

## Run locally (Windows PowerShell; macOS/Linux use `.venv/bin/python`)

Backend (Python 3.11+; 3.13 used):

```powershell
cd backend
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env      # optional: add LLM / MobSF / dynamic-provider keys
.venv\Scripts\python -m uvicorn app.main:app --port 8000
```

Frontend, either way:

* **Single port (demo):** `cd frontend; npm install; npm run build`. FastAPI then serves the UI at http://localhost:8000.
* **Dev with hot reload:** `cd frontend; npm install; npm run dev`, then open http://localhost:5173 (proxies `/api` to :8000).

Test APKs: `backend\.venv\Scripts\python backend\tests\fixtures\build_apks.py` writes `backend/tests/fixtures/out/`:
`benign_notes.apk`, `suspicious_fake_messenger.apk` (named "WhatsApp", banking-trojan-style capabilities, no runnable code),
`listed_wikipedia_like.apk`, and two invalid files.

Tests: `cd backend; .venv\Scripts\python -m pytest -v` (offline) and `.venv\Scripts\python tests\live_google_check.py` (live Google).

### Optional integrations

* **LLM:** `LLM_PROVIDER=anthropic`, `LLM_API_KEY=...`, `LLM_MODEL=claude-opus-5-5`. Other providers can be added in `app/llm.py::_call_provider`.
* **MobSF:** `docker run -p 8008:8000 opensecurity/mobile-security-framework-mobsf:latest`, then `MOBSF_URL=http://127.0.0.1:8008` and `MOBSF_API_KEY=<key from MobSF>`.
* **Dynamic:** any of `VIRUSTOTAL_API_KEY`, `HYBRID_ANALYSIS_API_KEY`, `TRIAGE_API_KEY` (hash lookup only, tried in that order).
* Or `docker compose up --build` (needs `backend/.env`).


## Accepted inputs

| Input | What happens |
|---|---|
| `.apk` (or any ZIP containing `AndroidManifest.xml`) | Android engine: MobSF + Androguard, optional Google Play check |
| `.xapk` / `.apks` / `.apkm` (split-APK bundles) | The base APK is extracted and analysed; config/split APKs are listed in the note |
| `.zip` | An APK inside is preferred; otherwise the most relevant file (executable > script > document > other) is analysed with the file engine, and the note lists what was skipped |
| Password-protected `.zip` (ZipCrypto or AES, e.g. MalwareBazaar downloads) | The password `infected` is tried automatically; another password can be typed in the upload screen |
| ELF (Linux / Android native / IoT), Windows EXE/DLL, Mach-O, DEX | File engine: pyelftools / pefile parsers (segments, sections + entropy, imports, signature, packers), behaviour rules on strings and imports |
| Scripts (PowerShell, shell, batch, JS, VBS, Python, HTA…) | Obfuscation, download-and-execute, AMSI bypass, persistence, reverse shells |
| PDF / Office (`.doc/.docx/.xls/.xlsm`…, RTF) | pdfid-style keyword counts (auto-run JavaScript, /Launch, embedded files); olevba macro analysis, remote templates, DDE |
| `.jar`, other archives, text, unknown binaries | Class/manifest inspection, archive listing, entropy, strings and indicator extraction |
| Folder (drag a folder in, or "Choose a folder instead") | Every file is listed (apps, executables and scripts first); one is picked and uploaded |
| `.aab` | Analysed as an archive, with a note to convert it with `bundletool` for the full Android analysis |

Uploads and anything decrypted from an archive are analysed **in memory** and never written to disk (host antivirus would otherwise quarantine samples mid-analysis); only APKs are written to a temporary job folder, which is deleted afterwards. Nothing is ever executed. Google Play verification only applies to Android apps.

Hashes, cache and VirusTotal lookups always use the SHA-256 of the APK actually analysed, not of the container. Archives are read with entry-count and expanded-size limits.

## Report download

`GET /api/report/{id}/pdf` returns a PDF with the risk band, points-by-category chart, top contributions, findings-by-severity bar, key concerns, identity table, Google comparison (ON mode only), dynamic results, evidence appendix, permissions and limitations. `GET /api/report/{id}?download=true` still returns the raw JSON.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/analyze` | multipart `file` + `google_verification=true\|false` → `analysis_id` (any file type; 400 on empty input or a wrong archive password, 413 over limit) |
| POST | `/api/reanalyze` | `{"analysis_id", "google_verification"}`: new mode-specific report from cached static results |
| GET | `/api/analyze/{id}` | status, stages, partial results, final report |
| GET | `/api/report/{id}` | structured report; `?download=true` for a JSON file |
| GET | `/api/icon/{sha256}` | icon extracted from the APK |
| GET | `/api/health` | dependency status |

Shared contract: `backend/app/schemas.py` (`AnalysisResult`). OFF mode always has `google_play.status = "skipped"`.

## Safety properties

APKs are parsed as data and never executed. Uploads are stored under a random job directory and deleted
after analysis; only static results and the icon are cached (72 h TTL). The APK is never sent to Google or to a sandbox.
APK text is treated as untrusted in the LLM prompt (a prompt-injection string is part of the test fixture).
The LLM cannot change the score or category, and cited evidence IDs are validated. No credentials are hardcoded.

## Team ownership

| Developer | Owns |
|---|---|
| 1 · Static analysis | `app/static/` (androguard_engine, mobsf_client, rules, engine) |
| 2 · Google & dynamic | `app/google_play.py`, `app/dynamic.py` |
| 3 · Backend & AI | `app/main.py`, `schemas.py`, `pipeline.py`, `risk.py`, `llm.py`, `report.py`, `cache.py`, `config.py` |
| 4 · Frontend & demo | `frontend/`, this README's demo section |

## Demo script (≈5 min)

1. **Problem:** people sideload APKs and cannot read scanner output.
2. Open http://localhost:8000. Point out the health chips (engine, AI, dynamic) so judges see what is live.
3. **Verification OFF:** upload `suspicious_fake_messenger.apk`, toggle OFF, Analyse. Walk through the real stages
   (Google stage shows *skipped*). Report: High Risk, plain-language concerns with evidence chips, precautions,
   and "What was not checked". Click a chip to jump to the Technical View and the score breakdown.
4. **Verification ON:** click **Turn Verification ON and Reanalyse**. Static analysis is reused (labelled
   "Previously analysed"). New section: APK vs Google Play side by side. Name "WhatsApp" matches `com.whatsapp`,
   but the package differs → *Possible Brand Impersonation*, signing certificate "Not verifiable".
5. **Contrast:** upload `benign_notes.apk` with ON → *No Matching Listing*, still Low Risk (sideloaded ≠ malicious).
   Optionally `listed_wikipedia_like.apk` → *Exact Package Listing Found*, which still does not prove authenticity.
6. **Architecture:** Androguard/MobSF → evidence extraction → optional Google verification → risk engine → LLM → report.
7. **Close:** the same engine works without Google and gets richer with it; every claim links to evidence.

Say clearly that the demo APKs are synthetic test fixtures, and state which integrations are configured.
