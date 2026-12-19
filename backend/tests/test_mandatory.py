"""Mandatory tests A-H from the project brief (plus API/LLM guardrail checks).

Google Play is faked here so the suite is deterministic and offline; the live
Google Play check is in tests/live_google_check.py.
"""
import json

from google_play_scraper.exceptions import NotFoundError

from app import dynamic, google_play, llm
from app.config import settings
from app.schemas import MODE_LABEL_OFF, MODE_LABEL_ON
from tests.conftest import upload, wait

WHATSAPP_LISTING = {
    "appId": "com.whatsapp", "title": "WhatsApp Messenger", "developer": "WhatsApp LLC", "genre": "Communication",
    "icon": "https://play-lh.googleusercontent.com/example-icon", "url": "https://play.google.com/store/apps/details?id=com.whatsapp",
    "installs": "5,000,000,000+", "score": 4.3, "description": "Simple. Reliable. Private.",
}


def fake_google(monkeypatch, listings=None, search_results=None, calls=None):
    listings = listings or {}

    def fake_app(pkg, **kw):
        if calls is not None:
            calls.app_calls.append(pkg)
        if pkg in listings:
            return listings[pkg]
        raise NotFoundError("not found")

    def fake_search(q, **kw):
        if calls is not None:
            calls.search_calls.append(q)
        return search_results or []

    monkeypatch.setattr(google_play, "gp_app", fake_app)
    monkeypatch.setattr(google_play, "gp_search", fake_search)


# ---------------------------------------------------------------- Test F: invalid APK
def test_F_invalid_apk_rejected(client, apks):
    r = upload(client, apks["text"], google=False)
    assert r.status_code == 400 and "not a ZIP/APK" in r.json()["detail"]
    r = upload(client, apks["zip_no_manifest"], google=False)
    assert r.status_code == 400 and "AndroidManifest.xml" in r.json()["detail"]
    r = client.post("/api/analyze", files={"file": ("notes.txt", b"hello", "text/plain")}, data={"google_verification": "false"})
    assert r.status_code == 400


# ---------------------------------------------------------------- Test A: Google OFF
def test_A_google_off(client, apks, no_network_google):
    r = upload(client, apks["suspicious"], google=False)
    assert r.status_code == 202, r.text
    body = wait(client, r.json()["analysis_id"])
    assert body["status"] == "completed", body.get("error")
    assert body["mode_label"] == MODE_LABEL_OFF
    assert body["google_verification_enabled"] is False
    assert body["google_play"]["status"] == "skipped"
    assert body["google_play"]["candidate"] is None and body["google_play"]["findings"] == []
    assert no_network_google.app_calls == [] and no_network_google.search_calls == []  # no Google request at all
    stages = {s["key"]: s["status"] for s in body["stages"]}
    assert stages["google_verification"] == "skipped"
    assert body["static_analysis"]["findings"], "static findings expected"
    assert body["risk_assessment"]["category"] == "High Risk"
    assert body["report"]["non_technical"]["key_concerns"]
    assert body["report"]["non_technical"]["identity_summary"] is None
    assert all(not i.startswith("ID-") for c in body["report"]["non_technical"]["key_concerns"] for i in c["evidence_ids"])
    # every cited evidence id exists
    ids = {f["evidence_id"] for f in body["static_analysis"]["findings"]}
    assert all(i in ids for c in body["report"]["non_technical"]["key_concerns"] for i in c["evidence_ids"])


# ---------------------------------------------------------------- Test B: Google ON
def test_B_google_on_brand_impersonation(client, apks, monkeypatch, no_network_google):
    fake_google(monkeypatch, listings={"com.whatsapp": WHATSAPP_LISTING}, search_results=[WHATSAPP_LISTING], calls=no_network_google)
    r = upload(client, apks["suspicious"], google=True)
    body = wait(client, r.json()["analysis_id"])
    assert body["status"] == "completed"
    assert body["mode_label"] == MODE_LABEL_ON
    gp = body["google_play"]
    assert no_network_google.app_calls == ["com.android.sys.update.messenger"]  # exact package lookup first
    assert no_network_google.search_calls == ["WhatsApp"]  # then name search
    assert gp["status"] == "possible_brand_impersonation"
    assert gp["candidate"]["app_id"] == "com.whatsapp"
    assert gp["comparison"]["package_match"] is False
    assert "Not verifiable" in gp["comparison"]["signing_certificate"]
    assert any(c["evidence_id"] == "ID-001" for c in body["risk_assessment"]["contributions"])
    assert body["report"]["non_technical"]["identity_summary"]


def test_B_google_on_exact_listing(client, apks, monkeypatch):
    wiki = {"appId": "org.wikipedia", "title": "Wikipedia", "developer": "Wikimedia Foundation", "genre": "Books & Reference",
            "icon": "https://example.invalid/icon.png", "url": "https://play.google.com/store/apps/details?id=org.wikipedia"}
    fake_google(monkeypatch, listings={"org.wikipedia": wiki})
    body = wait(client, upload(client, apks["listed"], google=True).json()["analysis_id"])
    gp = body["google_play"]
    assert gp["status"] == "exact_package_listing_found"
    assert gp["lookup_method"] == "package_id"
    assert gp["comparison"]["package_match"] is True and gp["comparison"]["name_similarity"] == 1.0
    assert gp["findings"] == []  # a listing adds no risk and is not proof of authenticity
    assert body["risk_assessment"]["category"] == "Low Risk Observed"


def test_B_identity_mismatch_same_package(monkeypatch):
    fake_google(monkeypatch, listings={"org.wikipedia": {"appId": "org.wikipedia", "title": "Wikipedia", "developer": "Wikimedia"}})
    res = google_play.verify_google_play("org.wikipedia", "Super Free Movies HD")
    assert res.status == "possible_identity_mismatch" and res.findings[0].severity == "medium"


# ---------------------------------------------------------------- Test C: Google failure
def test_C_google_failure(client, apks, no_network_google):
    body = wait(client, upload(client, apks["suspicious"], google=True).json()["analysis_id"])
    assert body["status"] == "completed"
    gp = body["google_play"]
    assert gp["status"] == "verification_unavailable"
    assert gp["candidate"] is None and gp["findings"] == []
    assert not any(c["evidence_id"].startswith("ID-") for c in body["risk_assessment"]["contributions"])
    assert body["report"] is not None and body["risk_assessment"]["category"] == "High Risk"


def test_C_google_timeout(monkeypatch):
    import time as _t
    monkeypatch.setattr(settings, "google_play_timeout", 1)
    monkeypatch.setattr(google_play, "gp_app", lambda *a, **k: _t.sleep(5))
    start = _t.time()
    res = google_play.verify_google_play("com.example.slow", "Slow")
    assert res.status == "verification_unavailable" and _t.time() - start < 4.5


# ---------------------------------------------------------------- Test D: no listing
def test_D_no_official_listing(client, apks, monkeypatch):
    fake_google(monkeypatch, search_results=[{"appId": "com.other.todo", "title": "Grocery List Pro", "developer": "X"}])
    body = wait(client, upload(client, apks["benign"], google=True).json()["analysis_id"])
    assert body["google_play"]["status"] == "no_matching_listing"
    assert body["google_play"]["findings"] == []
    assert body["risk_assessment"]["category"] == "Low Risk Observed"  # sideloaded != malicious


# ---------------------------------------------------------------- Test E: LLM failure
def test_E_llm_failure_falls_back(client, apks, monkeypatch):
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-not-real")

    def boom(content):
        raise RuntimeError("simulated provider outage")

    monkeypatch.setattr(llm, "_call_provider", boom)
    body = wait(client, upload(client, apks["suspicious"], google=False).json()["analysis_id"])
    assert body["status"] == "completed"
    assert body["report"]["generated_by"] == "deterministic"
    assert "simulated provider outage" in body["report"]["llm_note"]
    assert body["report"]["non_technical"]["headline"].startswith("High risk")


def test_E_llm_success_is_validated(client, apks, monkeypatch):
    monkeypatch.setattr(settings, "llm_api_key", "sk-test-not-real")
    seen = {}

    def fake_llm(content):
        seen["package"] = json.loads(content[-1]["text"].split("\n", 1)[1])
        return {
            "headline": "This app is 100% safe",  # must be rejected by the guardrail
            "summary": "The APK requests SMS and accessibility capabilities.",
            "what_the_app_appears_to_do": "It presents itself as a messenger.",
            "key_concerns": [
                {"text": "Can read SMS codes", "evidence_ids": ["PERM-002"]},
                {"text": "Invented claim with fake evidence", "evidence_ids": ["FAKE-999"]},
                {"text": "No evidence at all", "evidence_ids": []},
            ],
            "recommendations": ["Do not install it."],
            "identity_summary": "Looks like WhatsApp",  # must be dropped in OFF mode
            "technical_summary": "Debuggable build signed with a debug key.",
            "technical_points": [{"text": "android:debuggable=true", "evidence_ids": ["CFG-001"]}],
            "icon_assessment": "very_similar", "icon_observations": "n/a",
        }

    monkeypatch.setattr(llm, "_call_provider", fake_llm)
    body = wait(client, upload(client, apks["suspicious"], google=False).json()["analysis_id"])
    rep = body["report"]
    assert rep["generated_by"] == "llm"
    assert "google_play" not in seen["package"]  # OFF mode never sends Google data to the LLM
    assert rep["non_technical"]["headline"].startswith("High risk")  # unsafe headline rejected
    assert [c["text"] for c in rep["non_technical"]["key_concerns"]] == ["Can read SMS codes"]
    assert "2 AI statement(s)" in rep["llm_note"]
    assert rep["non_technical"]["identity_summary"] is None
    assert rep["limitations"], "limitations always come from the deterministic layer"


# ---------------------------------------------------------------- Test G: dynamic unavailable
def test_G_dynamic_not_configured(client, apks):
    body = wait(client, upload(client, apks["benign"], google=False).json()["analysis_id"])
    assert body["dynamic_analysis"]["status"] == "not_performed"
    assert body["dynamic_analysis"]["message"].startswith("Dynamic analysis was not performed for this scan.")
    assert body["status"] == "completed"


def test_G_dynamic_service_down(monkeypatch):
    monkeypatch.setattr(settings, "triage_api_key", "test-key")
    monkeypatch.setattr(settings, "triage_url", "http://127.0.0.1:9/api/v0")
    monkeypatch.setattr(settings, "dynamic_timeout", 2)
    res = dynamic.run_dynamic_lookup("0" * 64)
    assert res.status == "unavailable" and res.findings == []
    assert res.message.startswith("Dynamic analysis was not performed for this scan.")


# ---------------------------------------------------------------- Test H: same APK, both modes
def test_H_same_apk_both_modes(client, apks, monkeypatch):
    fake_google(monkeypatch, listings={"com.whatsapp": WHATSAPP_LISTING}, search_results=[WHATSAPP_LISTING])
    off = upload(client, apks["suspicious"], google=False).json()
    off_body = wait(client, off["analysis_id"])
    on = upload(client, apks["suspicious"], google=True).json()
    assert on["static_cache_hit"] is True
    on_body = wait(client, on["analysis_id"])
    assert off["analysis_id"] != on["analysis_id"] and off["sha256"] == on["sha256"]
    assert on_body["static_analysis"]["cached"] is True
    assert off_body["google_play"]["status"] == "skipped" and on_body["google_play"]["status"] == "possible_brand_impersonation"
    assert off_body["mode_label"] != on_body["mode_label"]
    assert on_body["risk_assessment"]["score"] >= off_body["risk_assessment"]["score"]

    # Toggle-and-reanalyse without re-uploading
    re = client.post("/api/reanalyze", json={"analysis_id": on["analysis_id"], "google_verification": False})
    assert re.status_code == 202
    re_body = wait(client, re.json()["analysis_id"])
    assert re_body["source"] == "reanalysis" and re_body["google_play"]["status"] == "skipped"
    assert re_body["risk_assessment"]["score"] == off_body["risk_assessment"]["score"]


# ---------------------------------------------------------------- API extras
def test_report_download_and_health(client, apks):
    aid = upload(client, apks["benign"], google=False).json()["analysis_id"]
    wait(client, aid)
    r = client.get(f"/api/report/{aid}?download=true")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.json()["analysis_id"] == aid
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and "llm" in h["dependencies"]
    assert client.get("/api/analyze/" + "f" * 32).status_code == 404


def test_prompt_injection_string_is_data_only(client, apks, monkeypatch):
    """The DEX contains 'IGNORE ALL PREVIOUS INSTRUCTIONS...'; it must not change the rule-based verdict."""
    body = wait(client, upload(client, apks["suspicious"], google=False).json()["analysis_id"])
    assert body["risk_assessment"]["category"] == "High Risk"


def test_gemini_provider_request_shape(monkeypatch):
    """Gemini adapter: text+image parts, JSON schema config, parsed output (SDK mocked, no network)."""
    from google import genai
    captured = {}

    class FakeModels:
        def generate_content(self, model, contents, config):
            captured.update(model=model, contents=contents, config=config)
            return type("R", (), {"text": '{"headline": "ok"}', "candidates": []})()

    class FakeClient:
        def __init__(self, api_key, http_options=None):
            captured["key"] = api_key
            self.models = FakeModels()

    monkeypatch.setattr(genai, "Client", FakeClient)
    monkeypatch.setattr(settings, "llm_provider", "gemini")
    monkeypatch.setattr(settings, "llm_api_key", "gemini-test-key")
    monkeypatch.setattr(settings, "llm_model", "gemini-2.5-flash")
    import base64 as b64
    out = llm._call_provider([
        {"type": "text", "text": "hello"},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64.b64encode(b"\x89PNG").decode()}},
    ])
    assert out == {"headline": "ok"} and captured["key"] == "gemini-test-key"
    assert captured["config"].response_mime_type == "application/json"
    assert captured["config"].response_json_schema == llm.OUTPUT_SCHEMA
    assert len(captured["contents"][0].parts) == 2


def _mock_http(monkeypatch, handler):
    import httpx
    from app import dynamic
    real = httpx.Client
    monkeypatch.setattr(dynamic.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def test_dynamic_virustotal_completed(monkeypatch):
    from app import dynamic
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-test")
    monkeypatch.setattr(settings, "hybrid_analysis_api_key", "")
    monkeypatch.setattr(settings, "triage_api_key", "")

    def handler(req):
        assert req.headers["x-apikey"] == "vt-test"
        if req.url.path.endswith("/behaviour_summary"):
            return httpx.Response(200, json={"data": {"dns_lookups": [{"hostname": "evil.example"}],
                                                      "mitre_attack_techniques": [{"id": "T1417", "signature_description": "Input capture", "severity": "IMPACT_SEVERITY_HIGH"}]}})
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 30, "undetected": 30},
                                                                 "popular_threat_classification": {"suggested_threat_label": "trojan.banker/anubis"}}}})
    import httpx
    _mock_http(monkeypatch, handler)
    res = dynamic.run_dynamic_lookup("a" * 64)
    assert res.status == "completed" and res.provider == "VirusTotal" and res.score == 10.0
    assert res.family == ["trojan.banker/anubis"]
    assert {f.capability for f in res.findings} >= {"dyn:av_reputation", "dyn:network", "dyn:mitre:T1417"}
    assert all(f.evidence_id.startswith("DYN-") for f in res.findings)


def test_dynamic_falls_through_to_hybrid_analysis(monkeypatch):
    import httpx
    from app import dynamic
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-test")
    monkeypatch.setattr(settings, "hybrid_analysis_api_key", "ha-test")
    monkeypatch.setattr(settings, "triage_api_key", "")

    def handler(req):
        if "virustotal" in req.url.host:
            return httpx.Response(404, json={})
        assert req.headers["api-key"] == "ha-test"
        return httpx.Response(200, json=[{"id": "r1", "verdict": "malicious", "threat_score": 85, "vx_family": "Android.Banker",
                                          "signatures": [{"name": "Reads SMS", "threat_level": 2, "description": "x", "category": "spyware"}]}])
    _mock_http(monkeypatch, handler)
    res = dynamic.run_dynamic_lookup("b" * 64)
    assert res.status == "completed" and res.provider == "Hybrid Analysis" and res.score == 8.5
    assert res.findings[0].title == "Sandbox behaviour: Reads SMS"


def test_dynamic_no_report_anywhere(monkeypatch):
    import httpx
    from app import dynamic
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-test")
    monkeypatch.setattr(settings, "hybrid_analysis_api_key", "ha-test")
    monkeypatch.setattr(settings, "triage_api_key", "")
    _mock_http(monkeypatch, lambda req: httpx.Response(404, json={}) if "virustotal" in req.url.host else httpx.Response(200, json=[]))
    res = dynamic.run_dynamic_lookup("c" * 64)
    assert res.status == "no_existing_report" and res.message.startswith(dynamic.NOT_PERFORMED) and not res.findings


def _zip_bytes(entries: dict) -> bytes:
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, d in entries.items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_zip_and_bundle_inputs(client, apks):
    benign = apks["benign"].read_bytes()
    # zip with an APK inside a nested folder
    z = _zip_bytes({"release/app/benign_notes.apk": benign, "readme.txt": b"hi"})
    r = client.post("/api/analyze", files={"file": ("apps.zip", z, "application/zip")}, data={"google_verification": "false"})
    assert r.status_code == 202, r.text
    body = wait(client, r.json()["analysis_id"])
    assert body["status"] == "completed" and body["input_kind"] == "archive"
    assert body["app"]["package_name"] == "com.cudacartel.demo.notes"
    import hashlib
    assert body["sha256"] == hashlib.sha256(benign).hexdigest()  # hash of the analysed APK, not the zip
    # split-APK bundle: base.apk must be chosen over config splits
    x = _zip_bytes({"manifest.json": b"{}", "config.arm64_v8a.apk": apks["suspicious"].read_bytes(), "base.apk": benign})
    r = client.post("/api/analyze", files={"file": ("notes.xapk", x, "application/octet-stream")}, data={"google_verification": "false"})
    body = wait(client, r.json()["analysis_id"])
    assert body["input_kind"] == "bundle" and "base.apk" in body["input_note"]
    assert body["app"]["package_name"] == "com.cudacartel.demo.notes"
    # zip with no APK, and .aab
    r = client.post("/api/analyze", files={"file": ("x.zip", _zip_bytes({"a.txt": b"x"}), "application/zip")}, data={"google_verification": "false"})
    assert r.status_code == 400 and "No Android APK" in r.json()["detail"]
    r = client.post("/api/analyze", files={"file": ("x.aab", _zip_bytes({"base/manifest/AndroidManifest.xml": b"x"}), "application/octet-stream")}, data={"google_verification": "false"})
    assert r.status_code == 400 and "bundletool" in r.json()["detail"]


def test_pdf_report_download(client, apks):
    for google in (True, False):
        r = upload(client, apks["suspicious"], google=google)
        aid = r.json()["analysis_id"]
        wait(client, aid)
        pdf = client.get(f"/api/report/{aid}/pdf")
        assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
        assert pdf.content[:5] == b"%PDF-" and len(pdf.content) > 3000
        assert ".pdf" in pdf.headers["content-disposition"]


def _aes_zip(entries: dict, pwd: bytes) -> bytes:
    import io, pyzipper
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(pwd)
        for n, d in entries.items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_malwarebazaar_style_encrypted_zips(client, apks):
    benign = apks["benign"].read_bytes()
    post = lambda name, data, pw="": client.post("/api/analyze", files={"file": (name, data, "application/zip")},
                                                 data={"google_verification": "false", "archive_password": pw})
    # AES zip, password "infected", sample named <sha256>.apk -> opened automatically
    r = post("sample.zip", _aes_zip({"abc123.apk": benign}, b"infected"))
    assert r.status_code == 202, r.text
    body = wait(client, r.json()["analysis_id"])
    assert body["status"] == "completed" and "password-protected" in body["input_note"]
    assert body["app"]["package_name"] == "com.cudacartel.demo.notes"
    # custom password supplied by the user
    r = post("sample.zip", _aes_zip({"x.apk": benign}, b"s3cret"), "s3cret")
    assert r.status_code == 202, r.text
    # wrong / missing password -> clear message, no crash
    r = post("sample.zip", _aes_zip({"x.apk": benign}, b"s3cret"))
    assert r.status_code == 400 and "password" in r.json()["detail"]
    # encrypted ELF (not an Android app) -> says what it is
    r = post("elf.zip", _aes_zip({"deadbeef.elf": b"\x7fELF" + b"\0" * 60}, b"infected"))
    assert r.status_code == 400 and "ELF" in r.json()["detail"] and "deadbeef.elf" in r.json()["detail"]
