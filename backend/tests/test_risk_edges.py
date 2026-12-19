"""Risk-category edge cases. The rules are generic (thresholds and evidence types), so these tests use synthetic
inputs only. The core invariant: the score always sits inside the band of the category it is shown with
(Low < 30, Suspicious 30-59, High 60+), and whenever an escalation or hold moves it, the report says why."""
import itertools

import pytest

from app import dynamic, report, risk
from app.pdf_report import build_pdf
from app.schemas import AnalysisResult, AppInfo, DynamicAnalysis, Finding, StaticAnalysis

BANDS = {"High Risk": (60, 100), "Suspicious": (30, 59), "Low Risk Observed": (0, 29)}


# ── builders ────────────────────────────────────────────────────────────────
class _Resp:
    def __init__(self, code, data):
        self.status_code, self._data = code, data

    def json(self):
        return self._data

    def raise_for_status(self):
        pass


def virustotal(monkeypatch, malicious: int, total: int, label: str = "") -> DynamicAnalysis:
    """Run the real VirusTotal parser against a canned API response (no network)."""
    attrs = {"last_analysis_stats": {"malicious": malicious, "suspicious": 0, "undetected": total - malicious, "harmless": 0}}
    if label:
        attrs["popular_threat_classification"] = {"suggested_threat_label": label}

    class _Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **k):
            return _Resp(404, {}) if url.endswith("/behaviour_summary") else _Resp(200, {"data": {"attributes": attrs}})

    monkeypatch.setattr(dynamic.httpx, "Client", _Client)
    return dynamic._virustotal("a" * 64)


def sandbox(score: float, provider: str = "Hybrid Analysis") -> DynamicAnalysis:
    return DynamicAnalysis(status="completed", provider=provider, score=score, findings=[])


_TYPES = ["behaviour", "code", "network", "configuration"]  # caps 45 / 25 / 15 / 15


def static(points: float, strong: bool = False, artifact: str = "elf", packed: bool = False) -> StaticAnalysis:
    """Static result whose capped evidence sums to `points` (spread across categories so caps do not bite)."""
    caps = {"behaviour": 45, "code": 25, "network": 15, "configuration": 15}
    findings, left, i = [], float(points), 0
    for t in _TYPES:
        take = min(left, caps[t])
        if take > 0:
            findings.append(Finding(evidence_id=f"T-{i:03d}", type=t, severity="high" if strong and i == 0 else "medium",
                                    title=f"rule {i}", description="", source="rules", capability=f"rule:{i}", weight=take))
            i, left = i + 1, left - take
    if packed:
        findings.append(Finding(evidence_id="P-001", type="code", severity="low", title="Packed", description="",
                                source="rules", capability="packer", weight=0.0))
    return StaticAnalysis(artifact=artifact, findings=findings, dex_files=["classes.dex"] if artifact == "android_apk" else [])


def check_invariants(ra):
    if ra.category in BANDS:
        lo, hi = BANDS[ra.category]
        assert lo <= ra.score <= hi, f"{ra.category} shown with score {ra.score}"
    if ra.score != ra.evidence_score or ra.decided_by in ("antivirus", "sandbox", "held"):
        assert ra.adjustment, "a moved score or escalated category must explain itself"
    assert ra.rationale[0].startswith(f"Evidence score {ra.evidence_score}/100")


# ── VirusTotal is reputation, never a sandbox verdict ──────────────────────
def test_virustotal_ratio_is_not_a_sandbox_score(monkeypatch):
    dyn = virustotal(monkeypatch, 33, 63, "trojan.mirai/berbew")
    assert dyn.score is None and (dyn.av_malicious, dyn.av_total) == (33, 63)
    ra = risk.evaluate(static(0), dyn, None, False)
    assert ra.decided_by == "antivirus"
    assert not any("sandbox" in r.lower() for r in ra.rationale)


def test_legacy_virustotal_score_does_not_escalate():
    """Old stored results may still carry the derived VirusTotal 'score'; it must be ignored."""
    legacy = DynamicAnalysis(status="completed", provider="VirusTotal", score=10.0, av_malicious=0, av_total=63)
    ra = risk.evaluate(static(10, artifact="pe"), legacy, None, False)
    assert ra.category == "Low Risk Observed" and ra.decided_by == "evidence"


# ── the reported case: packed binary, little static evidence, strong AV consensus ──
def test_packed_binary_escalated_by_antivirus_reports_consistent_score(monkeypatch):
    """Same shape as a packed IoT binary: no readable behaviour, only packing/structure findings, strong AV consensus."""
    dyn = virustotal(monkeypatch, 33, 63, "trojan.mirai/berbew")
    st = StaticAnalysis(artifact="elf", findings=[
        Finding(evidence_id="CFG-001", type="configuration", severity="low", title="Statically linked and stripped", description="",
                source="rules", capability="elf:static_stripped", weight=2.0),
        Finding(evidence_id="CODE-001", type="code", severity="medium", title="Section headers removed", description="",
                source="rules", capability="packer", weight=4.0),
        Finding(evidence_id="CODE-002", type="code", severity="medium", title="Whole file is highly random", description="",
                source="rules", capability="packer", weight=6.0),
    ])
    ra = risk.evaluate(st, dyn, None, False)
    assert ra.category == "High Risk" and ra.score == 60 and ra.evidence_score < 60
    assert "33 of 63 antivirus engines" in ra.adjustment and f"scored {ra.evidence_score}/100" in ra.adjustment
    check_invariants(ra)

    job = AnalysisResult(analysis_id="t", google_verification_enabled=False, mode_label="File Security Analysis", status="completed",
                         app=AppInfo(name="sample.elf", file_type="ELF executable", sha256="a" * 64, artifact="elf"),
                         static_analysis=st, dynamic_analysis=dyn, risk_assessment=ra)
    rep = report.build_deterministic(job)
    assert rep.non_technical.headline.startswith("High risk: 33 of 63 antivirus engines")
    assert "60/100 (High Risk)" in rep.non_technical.summary and ra.adjustment in rep.non_technical.summary
    assert "packed or encrypted" in rep.non_technical.what_the_app_appears_to_do
    job.report = rep
    assert build_pdf(job)[:4] == b"%PDF"


# ── antivirus thresholds ────────────────────────────────────────────────────
@pytest.mark.parametrize("malicious,total,expected,by", [
    (0, 63, "Low Risk Observed", "evidence"),
    (1, 63, "Low Risk Observed", "evidence"),
    (2, 63, "Low Risk Observed", "evidence"),
    (3, 63, "Suspicious", "antivirus"),       # >= 3 engines: at least Suspicious
    (5, 63, "Suspicious", "antivirus"),       # 5 engines but only 7.9 %
    (5, 30, "High Risk", "antivirus"),        # 5 engines and >= 15 %
    (9, 70, "Suspicious", "antivirus"),       # 12.9 %, below 10 engines
    (10, 70, "High Risk", "antivirus"),       # >= 10 engines
    (63, 63, "High Risk", "antivirus"),
])
def test_antivirus_thresholds(monkeypatch, malicious, total, expected, by):
    ra = risk.evaluate(static(0, artifact="pe"), virustotal(monkeypatch, malicious, total), None, False)
    assert (ra.category, ra.decided_by) == (expected, by)
    check_invariants(ra)


def test_antivirus_does_not_lower_a_stronger_evidence_score(monkeypatch):
    ra = risk.evaluate(static(80, strong=True), virustotal(monkeypatch, 12, 63), None, False)
    assert ra.category == "High Risk" and ra.score >= 80 and ra.score == ra.evidence_score


# ── real sandbox verdicts ───────────────────────────────────────────────────
@pytest.mark.parametrize("provider", ["Hybrid Analysis", "Hatching Triage"])
def test_sandbox_score_boundary(provider):
    high = risk.evaluate(static(5, artifact="pe"), sandbox(8.0, provider), None, False)
    assert high.category == "High Risk" and high.decided_by == "sandbox" and high.score == 60
    assert provider in high.adjustment
    low = risk.evaluate(static(5, artifact="pe"), sandbox(7.9, provider), None, False)
    assert low.category == "Low Risk Observed" and low.decided_by == "evidence"


# ── evidence-only boundaries ────────────────────────────────────────────────
@pytest.mark.parametrize("points,strong,expected,score", [
    (29, False, "Low Risk Observed", 29),
    (30, False, "Suspicious", 30),
    (59, True, "Suspicious", 59),
    (60, True, "High Risk", 60),
    (60, False, "Suspicious", 59),   # held: no strong indicator, capped into the Suspicious band
    (95, False, "Suspicious", 59),
    (95, True, "High Risk", 95),
])
def test_evidence_boundaries(points, strong, expected, score):
    ra = risk.evaluate(static(points, strong=strong, artifact="pe"), None, None, False)
    assert (ra.category, ra.score, ra.evidence_score) == (expected, score, points)
    if ra.decided_by == "held":
        assert f"adds up to {points}/100" in ra.adjustment
    check_invariants(ra)


def test_low_score_on_packed_or_incomplete_input_is_inconclusive():
    assert risk.evaluate(static(10, packed=True), None, None, False).category == "Inconclusive"
    apk_no_dex = static(10, artifact="android_apk").model_copy(update={"dex_files": []})
    assert risk.evaluate(apk_no_dex, None, None, False).category == "Inconclusive"
    failed = StaticAnalysis(status="failed")
    ra = risk.evaluate(failed, None, None, False)
    assert ra.category == "Inconclusive" and ra.score == 0


# ── exhaustive sweep: label and score never disagree ───────────────────────
def test_label_and_score_never_disagree(monkeypatch):
    av_cases = [None, (2, 63), (3, 63), (7, 63), (5, 30), (12, 63), (40, 63)]
    sandbox_cases = [None, 5.0, 9.0]
    count = 0
    for points, strong, artifact, packed, av, sb in itertools.product(
            [0, 12, 29, 30, 45, 59, 60, 75, 100], [False, True], ["android_apk", "elf", "pe"], [False, True], av_cases, sandbox_cases):
        if av and sb is not None:
            continue  # one provider answers per scan
        dyn = virustotal(monkeypatch, *av) if av else sandbox(sb) if sb is not None else None
        ra = risk.evaluate(static(points, strong, artifact, packed), dyn, None, False)
        check_invariants(ra)
        assert ra.score >= 0 and ra.score <= 100
        if ra.category == "High Risk":
            assert ra.decided_by in ("evidence", "antivirus", "sandbox")
        count += 1
    assert count == 972  # 9 score levels x 2 x 3 artifacts x 2 x 9 valid dynamic cases
