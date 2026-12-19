# Cyberneragallu: AI-Assisted Android APK & Binary Security Analyzer

> **Theme:** Cybersecurity (Anomaly Detection) · **Team:** CUDA CARTEL (Pranav Raj, Abhinav, Prathik, Darshitha)

Everyday users who sideload Android APKs or inspect suspicious files cannot easily interpret raw scanner output, permission lists, or signer certificates. **Cyberneragallu** correlates static analysis, optional Google Play identity verification, and hash-only threat intelligence into an **explainable, evidence-linked security report** with both a plain-language **Simple View** and a deep **Technical View**.

> **Core contribution:** We did not invent static or dynamic malware analysis—we built the **correlation, transparent scoring, and presentation of evidence**: explainable warnings, contextual risk, and optional Google Play identity comparison.

---

## How It Works

```mermaid
flowchart TD
    U["APK / File Upload"] --> V["Validation (In-Memory)"]
    V --> S["Static Engine (Androguard + MobSF / Any-File)"]
    S --> C[("SHA-256 Cache")]
    S --> GP["Google Play Check (Toggle ON)"]
    S --> DY["Dynamic Hash Lookup (VT / HA / Triage)"]
    S --> R["Transparent Risk Engine"]
    GP --> R
    DY --> R
    R --> B["Instant Rule-Based Report"]
    R --> L["Async LLM + Evidence Validation"]
    B --> UI["React UI (Simple + Technical) & PDF/JSON"]
    L --> UI
```

### Why It Stands Out for Judges
- **Instant + Non-Blocking AI:** A deterministic rule-based report appears ~1 second after upload; when an LLM (Gemini or Claude) is configured, it enriches the explanation asynchronously with **strict JSON-schema output**, **evidence-ID validation** (hallucinated IDs are dropped), and **multimodal icon comparison** when Google Play verification is ON.
- **Google Play Verification Toggle (ON vs. OFF):**
  - **OFF:** Zero network calls to Google; pure offline static + optional hash lookup.
  - **ON:** Checks exact package ID first, then searches by app name to catch **brand impersonation** (e.g., an APK named *"WhatsApp"* under a mismatched package name) and compares app icons side by side.
- **Any-File Static Engine:** Beyond APKs (`.apk`, `.xapk`, `.apks`, `.apkm`), it inspects **ELF, Windows PE, Mach-O, DEX, scripts, PDFs, Office macros/templates, JARs, and password-protected ZIPs** (auto-trying `infected` for MalwareBazaar samples).
- **Safety by Design:** Samples are parsed as data and **never executed**. Archives and decrypted payloads are analysed **in memory** so host AV does not quarantine them mid-scan; APKs are never uploaded to Google or third-party sandboxes, and APK strings are treated as untrusted data in LLM prompts.

---

## Integration & Verification Status

Full test logs: [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) · Scoring weights & rules: [docs/RISK_SCORING.md](docs/RISK_SCORING.md)

| Component | Status | Verification |
|---|---|---|
| **Static Analysis (Androguard)** | ✅ Working | Manifest, permissions, components, certificates, DEX indicators, URLs/IPs, packers |
| **Static Analysis (MobSF REST)** | ✅ Working | Tested live against MobSF in Docker (`:8008`); merges findings when `MOBSF_URL` + `MOBSF_API_KEY` are set |
| **Google Play Cross-Verification** | ✅ Working | Tested offline (fakes) and live 3× against `play.google.com` |
| **Transparent Risk Engine** | ✅ Working | Documented weights, category caps, and de-duplication |
| **LLM Explanation (Gemini / Claude)** | ✅ Working | Tested live with Gemini (both modes + multimodal icon comparison); Claude path mock-tested; falls back on quota/timeout (`LLM_TIMEOUT`, `LLM_THINKING`, `LLM_FALLBACK_MODELS`) |
| **Dynamic Hash Lookup** | ✅ Working | SHA-256 lookup only (VirusTotal → Hybrid Analysis → Triage; APK never uploaded). VirusTotal tested live; Hybrid Analysis & Triage mock-tested |
| **Any-File Static Engine** | ✅ Working | ELF (`pyelftools`), PE (`pefile`), Office macros (`oletools`), PDF, scripts, archives; tested with unit tests + MalwareBazaar Mirai MIPS sample |
| **React UI & Exports** | ✅ Working | Real-time stage progress, Simple/Technical views, side-by-side icons, toggle-and-reanalyse, 6-page PDF & JSON downloads |
| **Automated Test Suite** | ✅ Passing | `pytest`: 15 mandatory tests + extended input/PDF tests passing offline |
| **Docker Image / Compose** | ⚠️ Written | `Dockerfile` and `docker-compose.yml` provided, not yet built |

---

## Run Locally (Windows PowerShell)

> On macOS/Linux, replace `.venv\Scripts\python` with `.venv/bin/python`.

### 1. Backend (Python 3.11+)

```powershell
cd backend
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env      # optional: add LLM / MobSF / dynamic-provider keys
.venv\Scripts\python -m uvicorn app.main:app --port 8000
```

### 2. Frontend

* **Single port (recommended for demo):**
  ```powershell
  cd frontend
  npm install
  npm run build
  ```
  FastAPI serves the built UI at **http://localhost:8000**.

* **Dev mode (hot reload):**
  ```powershell
  cd frontend
  npm install
  npm run dev
  ```
  Open **http://localhost:5173** (proxies `/api` to `:8000`).

### 3. Test Fixtures & Automated Tests

```powershell
# Generate synthetic demo APKs in backend/tests/fixtures/out/:
# benign_notes.apk, suspicious_fake_messenger.apk, listed_wikipedia_like.apk, and invalid files
backend\.venv\Scripts\python backend\tests\fixtures\build_apks.py

# Run offline pytest suite and live Google Play check
cd backend
.venv\Scripts\python -m pytest -v
.venv\Scripts\python tests\live_google_check.py
```

### Optional Integrations (`backend/.env`)

* **LLM:** `LLM_PROVIDER=gemini` (or `anthropic`), `LLM_API_KEY=...`, `LLM_MODEL=...`. Additional providers can be wired in `app/llm.py::_call_provider`.
* **MobSF:** `docker run -p 8008:8000 opensecurity/mobile-security-framework-mobsf:latest`, then set `MOBSF_URL=http://127.0.0.1:8008` and `MOBSF_API_KEY=<key from MobSF>`.
* **Dynamic Hash Lookup:** Any of `VIRUSTOTAL_API_KEY`, `HYBRID_ANALYSIS_API_KEY`, `TRIAGE_API_KEY` (tried in that order; SHA-256 lookup only).
* **Docker Compose:** `docker compose up --build` (requires `backend/.env`).

---

## Accepted Inputs

| Input | Behaviour |
|---|---|
| `.apk` (or ZIP containing `AndroidManifest.xml`) | Android engine: Androguard (+ MobSF if configured) + optional Google Play check |
| `.xapk` / `.apks` / `.apkm` (split-APK bundles) | Extracts and analyses the base APK; lists config/split APKs in the note |
| `.zip` (including ZipCrypto / AES-encrypted) | Prefers an APK inside; otherwise analyses the highest-priority file (executable > script > document). Auto-tries password `infected` or accepts a custom password in the UI |
| `ELF`, Windows `EXE`/`DLL`, `Mach-O`, `DEX` | `pyelftools` / `pefile` parsers (segments, sections + entropy, imports, signatures, packers) + behaviour rules |
| Scripts (`.ps1`, `.sh`, `.bat`, `.js`, `.vbs`, `.py`, `.hta`…) | Detects obfuscation, download-and-execute, AMSI bypass, persistence, and reverse shells |
| PDF & Office (`.doc`/`.docx`/`.xls`/`.xlsm`, RTF) | `pdfid`-style keyword counts (`/JavaScript`, `/Launch`, embedded files); `olevba` macro, remote template, and DDE analysis |
| `.jar`, other archives, text, unknown binaries | Class/manifest inspection, archive listing, entropy, and string/indicator extraction |
| Folder (drag-and-drop or *"Choose a folder"*) | Lists all files (apps, executables, scripts first) so you can pick one to upload |
| `.aab` | Analysed as an archive, with guidance to convert via `bundletool` for full Android analysis |

> Hashes, cache keys (72 h TTL), and VirusTotal lookups always use the SHA-256 of the **inner analysed file**, not the outer container. Archives enforce entry-count and expanded-size limits.

---

## API & Report Exports

Shared contract: `backend/app/schemas.py` (`AnalysisResult`). OFF mode always sets `google_play.status = "skipped"`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/analyze` | Multipart `file` + `google_verification=true\|false` → returns `analysis_id` (`400` on empty input or wrong archive password, `413` over size limit) |
| `POST` | `/api/reanalyze` | `{"analysis_id", "google_verification"}` → generates a new mode-specific report from cached static results |
| `GET` | `/api/analyze/{id}` | Returns live status, stage progress, partial results, and final report |
| `GET` | `/api/report/{id}` | Structured JSON report (`?download=true` for file download) |
| `GET` | `/api/report/{id}/pdf` | Downloadable PDF report (risk band, category chart, top contributions, severity bar, identity table, dynamic results, evidence appendix) |
| `GET` | `/api/icon/{sha256}` | Icon extracted from the analysed APK |
| `GET` | `/api/health` | Dependency & integration status |

---

## Team Ownership

| Developer | Owns |
|---|---|
| **1 · Static Analysis** | `app/static/` (`androguard_engine`, `mobsf_client`, `rules`, `engine`) |
| **2 · Google & Dynamic** | `app/google_play.py`, `app/dynamic.py` |
| **3 · Backend & AI** | `app/main.py`, `schemas.py`, `pipeline.py`, `risk.py`, `llm.py`, `report.py`, `cache.py`, `config.py` |
| **4 · Frontend & Demo** | `frontend/`, demo script & PDF/UI presentation |

---

## Knowledge Graph (graphify)

A persistent codebase knowledge graph has been generated in `graphify-out/` across **43 files** (~37,578 words: 38 code files and 5 documentation/config files):

* **Graph size:** 538 nodes · 1,292 edges · 18 communities (93% `EXTRACTED`, 7% `INFERRED`)
* **Top god nodes:** `AnalysisResult` (32 edges), `analyse()` (25 edges), `Finding` (24 edges), `wait()` (19 edges), `_finish_common()` (18 edges), `StaticAnalysis` (17 edges), `ReportScreen()` (16 edges)
* **Key communities:** Cache & Pipeline Orchestration, React Frontend & API Client, Mandatory Test Suite, Any-File Static Scanner, LLM Report & Explanation, Androguard Static Engine, Dynamic Hash Lookup, Google Play Verification, PDF Report Exporter, MobSF Client Integration
* **Outputs:**
  * [graphify-out/GRAPH_REPORT.md](graphify-out/GRAPH_REPORT.md) — full audit report, community breakdown, and surprising connections
  * [graphify-out/graph.html](graphify-out/graph.html) — interactive browser visualization (open directly, no server required)
  * [graphify-out/graph.json](graphify-out/graph.json) — GraphRAG-ready JSON graph
