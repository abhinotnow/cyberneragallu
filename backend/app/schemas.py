"""Shared JSON contract between all analysis tracks and the frontend.

Owner: Developer 3. Changes here must be agreed with the whole team, because the
frontend (frontend/src/types.md mirrors this) and every analysis module depend on it.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
FindingType = Literal[
    "permission",
    "permission_combination",
    "component",
    "configuration",
    "certificate",
    "code",
    "network",
    "scanner",
    "dynamic",
    "identity",
    "behaviour",
]
StageStatus = Literal["pending", "running", "completed", "skipped", "failed"]
RiskCategory = Literal["Low Risk Observed", "Suspicious", "High Risk", "Inconclusive"]
GoogleStatus = Literal[
    "skipped",
    "exact_package_listing_found",
    "possible_identity_mismatch",
    "possible_brand_impersonation",
    "no_matching_listing",
    "inconclusive",
    "verification_unavailable",
]
DynamicStatus = Literal["completed", "not_performed", "no_existing_report", "unavailable"]

MODE_LABEL_OFF = "APK Security Analysis"
MODE_LABEL_ON = "APK Security Analysis + Google Play Cross-Verification"
MODE_LABEL_FILE = "File Security Analysis"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Finding(BaseModel):
    evidence_id: str
    type: FindingType
    severity: Severity
    title: str
    description: str
    source: str  # androguard | mobsf | triage | google_play | rules
    technical_evidence: list[str] = Field(default_factory=list)
    capability: Optional[str] = None  # used by the risk engine to avoid double counting
    weight: Optional[float] = None    # explicit rule weight (generic-file rules); None = engine default


class AppInfo(BaseModel):
    name: str = ""
    package_name: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    size_bytes: int = 0
    file_name: str = ""
    main_activity: Optional[str] = None
    icon_available: bool = False
    icon_url: Optional[str] = None
    artifact: str = "android_apk"   # android_apk | elf | pe | macho | dex | script | pdf | office | java_archive | archive | text | binary
    file_type: str = ""             # human-readable format label


class PermissionEntry(BaseModel):
    name: str
    short_name: str
    protection_level: str = "unknown"
    description: str = ""
    sensitive: bool = False
    capability: Optional[str] = None


class Component(BaseModel):
    kind: Literal["activity", "activity-alias", "service", "receiver", "provider"]
    name: str
    exported: bool
    exported_reason: str = ""
    permission: Optional[str] = None
    intent_actions: list[str] = Field(default_factory=list)


class CertificateInfo(BaseModel):
    signed: bool = False
    schemes: list[str] = Field(default_factory=list)
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    sha256_fingerprint: str = ""
    sha1_fingerprint: str = ""
    valid_from: str = ""
    valid_to: str = ""
    self_signed: Optional[bool] = None
    debug_certificate: bool = False
    signature_algorithm: str = ""


class StaticAnalysis(BaseModel):
    status: Literal["completed", "failed"] = "completed"
    engine: str = "androguard"
    engines_attempted: list[str] = Field(default_factory=list)
    engine_notes: list[str] = Field(default_factory=list)
    cached: bool = False
    analysed_at: str = Field(default_factory=utcnow)
    permissions: list[PermissionEntry] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    component_counts: dict[str, int] = Field(default_factory=dict)
    certificate: CertificateInfo = Field(default_factory=CertificateInfo)
    application_flags: dict[str, Optional[bool | str]] = Field(default_factory=dict)
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    native_libraries: list[str] = Field(default_factory=list)
    dex_files: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    error: Optional[str] = None
    artifact: str = "android_apk"
    # Generic-file details: {"format", "summary": [[k, v]], "tables": [{"title", "columns", "rows"}], "strings_sample": [...]}
    file_details: dict = Field(default_factory=dict)


class DynamicAnalysis(BaseModel):
    status: DynamicStatus = "not_performed"
    provider: Optional[str] = None
    message: str = "Dynamic analysis was not performed for this scan."
    score: Optional[float] = None
    report_url: Optional[str] = None
    family: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    av_malicious: Optional[int] = None   # antivirus engines flagging this exact hash (VirusTotal)
    av_total: Optional[int] = None


class PlayListing(BaseModel):
    title: str = ""
    app_id: str = ""
    developer: str = ""
    icon: Optional[str] = None
    genre: str = ""
    description: str = ""
    url: str = ""
    installs: str = ""
    score: Optional[float] = None
    version: str = ""
    name_similarity: Optional[float] = None


class IdentityComparison(BaseModel):
    package_match: Optional[bool] = None
    name_similarity: Optional[float] = None
    name_verdict: str = ""
    uploaded_name: str = ""
    listing_name: str = ""
    uploaded_package: str = ""
    listing_package: str = ""
    listing_developer: str = ""
    apk_certificate_subject: str = ""
    signing_certificate: str = (
        "Not verifiable: Google Play listings do not publish signing certificates, "
        "so the APK signer cannot be confirmed as the official publisher."
    )
    icons_available: bool = False
    icon_assessment: Optional[str] = None  # filled by the multimodal LLM when available
    icon_observations: Optional[str] = None


class GooglePlayVerification(BaseModel):
    status: GoogleStatus = "skipped"
    lookup_method: Literal["package_id", "app_name_search", "none"] = "none"
    message: str = ""
    candidate: Optional[PlayListing] = None
    other_candidates: list[PlayListing] = Field(default_factory=list)
    comparison: Optional[IdentityComparison] = None
    inconsistencies: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    duration_ms: Optional[int] = None


class RiskContribution(BaseModel):
    evidence_id: str
    title: str
    category: str
    points: float
    reason: str


class RiskAssessment(BaseModel):
    category: RiskCategory = "Inconclusive"
    score: int = 0                      # final score, always inside the band of `category` (Low <30, Suspicious 30-59, High 60+)
    max_score: int = 100
    evidence_score: int = 0             # capped sum of the weighted evidence, before any escalation or hold
    decided_by: Literal["evidence", "antivirus", "sandbox", "held", "incomplete"] = "evidence"
    adjustment: Optional[str] = None    # plain-language reason whenever score/category differ from the evidence alone
    contributions: list[RiskContribution] = Field(default_factory=list)
    category_points: dict[str, float] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)
    scoring_note: str = (
        "The score is a sum of documented, capped rule weights (0-100). It is an explainable "
        "indicator of observed risk signals, not a calibrated probability of malware."
    )


class EvidenceStatement(BaseModel):
    text: str
    evidence_ids: list[str] = Field(default_factory=list)


class NonTechnicalReport(BaseModel):
    headline: str = ""
    summary: str = ""
    what_the_app_appears_to_do: str = ""
    key_concerns: list[EvidenceStatement] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    not_performed: list[str] = Field(default_factory=list)
    identity_summary: Optional[str] = None


class TechnicalReport(BaseModel):
    summary: str = ""
    points: list[EvidenceStatement] = Field(default_factory=list)


class Report(BaseModel):
    generated_by: Literal["llm", "deterministic"] = "deterministic"
    llm_model: Optional[str] = None
    llm_note: Optional[str] = None
    non_technical: NonTechnicalReport = Field(default_factory=NonTechnicalReport)
    technical: TechnicalReport = Field(default_factory=TechnicalReport)
    limitations: list[str] = Field(default_factory=list)


class Stage(BaseModel):
    key: str
    label: str
    status: StageStatus = "pending"
    detail: str = ""
    started_at: Optional[str] = None
    finished_at: Optional[str] = None


class AnalysisResult(BaseModel):
    analysis_id: str
    sha256: str = ""
    google_verification_enabled: bool
    mode_label: str
    status: Literal["queued", "running", "completed", "failed"] = "queued"
    created_at: str = Field(default_factory=utcnow)
    completed_at: Optional[str] = None
    source: Literal["upload", "reanalysis"] = "upload"
    stages: list[Stage] = Field(default_factory=list)
    input_kind: str = "apk"  # apk | bundle | archive
    input_note: str = ""
    app: AppInfo = Field(default_factory=AppInfo)
    static_analysis: Optional[StaticAnalysis] = None
    dynamic_analysis: Optional[DynamicAnalysis] = None
    google_play: GooglePlayVerification = Field(default_factory=GooglePlayVerification)
    risk_assessment: Optional[RiskAssessment] = None
    report: Optional[Report] = None
    ai_status: Literal["not_configured", "pending", "completed", "failed"] = "not_configured"  # AI explanation arrives after the report
    error: Optional[str] = None


class AnalyzeAccepted(BaseModel):
    analysis_id: str
    sha256: str
    google_verification_enabled: bool
    mode_label: str
    status: str
    static_cache_hit: bool
