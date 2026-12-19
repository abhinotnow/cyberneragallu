# Graph Report - cyberneragalu  (2026-12-19)

## Corpus Check
- Corpus is ~37,578 words - fits in a single context window. You may not need a graph.

## Summary
- 538 nodes · 1292 edges · 18 communities (16 shown, 2 thin omitted)
- Extraction: 93% EXTRACTED · 7% INFERRED · 0% AMBIGUOUS · INFERRED: 85 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Cache & Pipeline Orchestration
- React Frontend & API Client
- Mandatory Test Suite
- Any-File Static Scanner
- LLM Report & Explanation
- Androguard Static Engine
- Backend Dependencies & Architecture
- Environment Configuration
- Synthetic APK Fixture Builder
- Dynamic Hash Lookup
- PDF Report Exporter
- Google Play Verification
- Frontend Build Config
- Docker Compose Setup
- MobSF Client Integration
- FastAPI Report Service

## God Nodes (most connected - your core abstractions)
1. `AnalysisResult` - 32 edges
2. `analyse()` - 25 edges
3. `Finding` - 24 edges
4. `wait()` - 19 edges
5. `_finish_common()` - 18 edges
6. `StaticAnalysis` - 17 edges
7. `analyse()` - 17 edges
8. `upload()` - 17 edges
9. `ReportScreen()` - 16 edges
10. `_F` - 15 edges

## Surprising Connections (you probably didn't know these)
- `Any-File Static Analysis Engine` --implements--> `oletools (0.60.2)`  [INFERRED]
  README.md → backend/requirements.txt
- `Any-File Static Analysis Engine` --implements--> `pefile (2024.8.26)`  [INFERRED]
  README.md → backend/requirements.txt
- `Any-File Static Analysis Engine` --implements--> `pyelftools (0.33)`  [INFERRED]
  README.md → backend/requirements.txt
- `Any-File Static Analysis Engine` --implements--> `pyzipper (0.4.0)`  [INFERRED]
  README.md → backend/requirements.txt
- `CUDA CARTEL: AI-Assisted Android APK Security Analyzer` --references--> `Offline Pytest Verification Suite`  [EXTRACTED]
  README.md → docs/TEST_RESULTS.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **APK Analysis & Reporting Pipeline** — readme_androguard_engine, readme_mobsf_integration, readme_google_play_verification, readme_dynamic_analysis_lookup, readme_risk_engine, readme_llm_explanation [EXTRACTED 1.00]
- **Generic File Engine Parsers** — readme_file_engine, backend_requirements_pyzipper, backend_requirements_pefile, backend_requirements_pyelftools, backend_requirements_oletools [INFERRED 0.95]

## Communities (18 total, 2 thin omitted)

### Community 0 - "Cache & Pipeline Orchestration"
Cohesion: 0.06
Nodes (39): icon_path(), load_report(), load_static(), save_icon(), save_report(), save_static(), _static_path(), skipped() (+31 more)

### Community 1 - "React Frontend & API Client"
Cohesion: 0.08
Nodes (55): dependencies, lucide-react@^1.94.0, react@^19.3.1, react-dom@^19.3.1, analyzeApk(), getAnalysis(), getHealth(), handle() (+47 more)

### Community 2 - "Mandatory Test Suite"
Cohesion: 0.07
Nodes (37): upload(), wait(), _aes_zip(), fake_google(), _mock_http(), _post_file(), test_A_google_off(), test_B_google_on_brand_impersonation() (+29 more)

### Community 3 - "Any-File Static Scanner"
Cohesion: 0.09
Nodes (32): analyse(), _archive(), detect(), _dex(), _elf(), entropy(), extract_strings(), _F (+24 more)

### Community 4 - "LLM Report & Explanation"
Cohesion: 0.14
Nodes (25): build_base_report(), build_evidence_package(), _call_gemini(), _call_provider(), _gemini_thinking(), generate_ai_report(), generate_report(), _icon_images() (+17 more)

### Community 5 - "Androguard Static Engine"
Cohesion: 0.12
Nodes (17): CertificateInfo, Component, PermissionEntry, analyse(), _application_flags(), _bool_attr(), _certificate(), _clean_url() (+9 more)

### Community 6 - "Backend Dependencies & Architecture"
Cohesion: 0.06
Nodes (28): androguard (4.1.4), anthropic (2.23.0), google-genai (3.12.0), google-play-scraper (1.4.0), oletools (0.60.2), pefile (2024.8.26), pyelftools (0.33), pytest (9.2.0) (+20 more)

### Community 7 - "Environment Configuration"
Cohesion: 0.08
Nodes (8): _env(), _env_bool(), _env_int(), Settings, apks(), client(), GoogleCalls, no_network_google()

### Community 8 - "Synthetic APK Fixture Builder"
Cohesion: 0.13
Nodes (11): A(), AXML, build_all(), build_dex(), build_png(), el(), launcher(), manifest() (+3 more)

### Community 9 - "Dynamic Hash Lookup"
Cohesion: 0.17
Nodes (18): _hybrid_analysis(), run_dynamic_lookup(), _triage(), _virustotal(), add(), _cap_of(), evaluate(), _weight() (+10 more)

### Community 10 - "PDF Report Exporter"
Cohesion: 0.12
Nodes (8): _band(), build_pdf(), footer(), _hbars(), P(), _safe(), _severity_bar(), _table()

### Community 11 - "Google Play Verification"
Cohesion: 0.17
Nodes (13): purge_expired(), _call(), _listing(), _lookup_package(), LookupUnavailable, name_similarity(), _norm(), _search() (+5 more)

### Community 12 - "Frontend Build Config"
Cohesion: 0.14
Nodes (17): devDependencies, tailwindcss@^4.3.5, @tailwindcss/vite@^4.3.5, vite@^8.4.4, @vitejs/plugin-react@^6.3.1, name, private, scripts (+9 more)

### Community 13 - "Docker Compose Setup"
Cohesion: 0.14
Nodes (13): build, depends_on, env_file, environment, ports, MOBSF_API_KEY, MOBSF_URL, environment (+5 more)

### Community 14 - "MobSF Client Integration"
Cohesion: 0.24
Nodes (6): _as_list(), _headers(), MobSFError, normalise(), run_scan(), _sev()

### Community 15 - "FastAPI Report Service"
Cohesion: 0.67
Nodes (3): fastapi (0.168.3), reportlab (5.1.3), FastAPI Analysis and Report API

## Knowledge Gaps
- **19 isolated node(s):** `fastapi (0.168.3)`, `androguard (4.1.4)`, `google-play-scraper (1.4.0)`, `anthropic (2.23.0)`, `google-genai (3.12.0)` (+14 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 170 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **2 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Finding` connect `Dynamic Hash Lookup` to `Mandatory Test Suite`, `Any-File Static Scanner`, `Androguard Static Engine`, `Google Play Verification`, `MobSF Client Integration`?**
  _High betweenness centrality (0.034) - this node is a cross-community bridge._
- **Are the 24 inferred relationships involving `AnalysisResult` (e.g. with `load_report()` and `save_report()`) actually correct?**
  _`AnalysisResult` has 24 INFERRED edges - model-reasoned connections that need verification._
- **What connects `fastapi (0.168.3)`, `androguard (4.1.4)`, `google-play-scraper (1.4.0)` to the rest of the system?**
  _19 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Cache & Pipeline Orchestration` be split into smaller, more focused modules?**
  _Cohesion score 0.06057945566286216 - nodes in this community are weakly interconnected._
- **Why does `AnalysisResult` connect `LLM Report & Explanation` to `Cache & Pipeline Orchestration`, `Dynamic Hash Lookup`, `PDF Report Exporter`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `Finding` (e.g. with `_F` and `name_findings()`) actually correct?**
  _`Finding` has 5 INFERRED edges - model-reasoned connections that need verification._
- **Should `React Frontend & API Client` be split into smaller, more focused modules?**
  _Cohesion score 0.07692307692307693 - nodes in this community are weakly interconnected._