"""PDF export of a finished analysis (Owner: Developer 4).

Built only from the stored AnalysisResult - nothing is recomputed or invented here.
Charts (static, print-friendly): risk-score band, risk points by category vs. cap,
findings by severity, top score contributions.
"""
from __future__ import annotations


import io
from collections import Counter
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from . import cache
from .risk import CATEGORY_CAPS, THRESHOLD_HIGH, THRESHOLD_SUSPICIOUS
from .schemas import AnalysisResult

# Palette (validated default instance): text inks, one series blue, reserved status colours.
INK = colors.HexColor("#191919")
INK2 = colors.HexColor("#666666")
GRID = colors.HexColor("#e5e5e5")
TRACK = colors.HexColor("#efefef")
SERIES = colors.HexColor("#257de0")
GOOD = colors.HexColor("#0aac23")
WARN = colors.HexColor("#fbb315")
SERIOUS = colors.HexColor("#f18a59")
CRIT = colors.HexColor("#dc3c3d")
NEUTRAL = colors.HexColor("#b4b4b4")
SEV_COLOR = {"critical": CRIT, "high": SERIOUS, "medium": WARN, "low": colors.HexColor("#84b9f3"), "info": NEUTRAL}
CAT_COLOR = {"High Risk": CRIT, "Suspicious": SERIOUS, "Low Risk Observed": GOOD, "Inconclusive": NEUTRAL}
CAT_LABEL = {"permissions": "Permissions", "permission_combinations": "Permission combinations", "code_indicators": "Code indicators",
             "configuration": "Configuration", "network": "Network", "scanner": "Scanner (MobSF)", "dynamic": "Dynamic (sandbox)",
             "identity": "Identity (Google Play)", "components": "Exported components",
             "behaviour": "Behaviour indicators", "behaviour_combinations": "Behaviour combinations"}
APK_CATS = ("permissions", "permission_combinations", "code_indicators", "configuration", "network", "scanner", "dynamic", "identity")
FILE_CATS = ("behaviour", "behaviour_combinations", "code_indicators", "configuration", "network", "dynamic")

W = A4[0] - 36 * mm
ss = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=18, leading=22, alignment=TA_LEFT, textColor=INK, spaceAfter=2)
H2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, leading=16, textColor=INK, spaceBefore=10, spaceAfter=4)
BODY = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.2, leading=12.5, textColor=INK)
SMALL = ParagraphStyle("s", parent=BODY, fontSize=7.8, leading=10, textColor=INK2)
CELL = ParagraphStyle("c", parent=BODY, fontSize=8, leading=10)


_TRANSLATE = str.maketrans({"\u2192": "->", "\u2190": "<-", "\u2265": ">=", "\u2264": "<=", "\u2248": "~", "\u2713": "v", "\u2717": "x"})


def _safe(text) -> str:
    """Built-in PDF fonts cover Windows-1252 only; replace anything else so nothing renders as a black box."""
    t = str(text or "").translate(_TRANSLATE)
    return t.encode("cp1252", errors="replace").decode("cp1252")


def P(text, style=BODY):
    return Paragraph(escape(_safe(text)), style)


def _band(score: int, category: str) -> Drawing:
    """Score on a 0-100 band with the documented thresholds, plus a labelled marker."""
    h = 24 * mm
    d = Drawing(W, h)
    x0, bw, y, bh = 0, W, 7 * mm, 5 * mm
    zones = [(0, THRESHOLD_SUSPICIOUS, GOOD, "Low (<30)"), (THRESHOLD_SUSPICIOUS, THRESHOLD_HIGH, WARN, "Suspicious (30-59)"),
             (THRESHOLD_HIGH, 100, CRIT, "High (60+, needs a strong indicator)")]
    for a, b, c, label in zones:
        d.add(Rect(x0 + bw * a / 100 + 1, y, bw * (b - a) / 100 - 2, bh, fillColor=c, strokeColor=None, fillOpacity=0.35))
        d.add(String(x0 + bw * a / 100 + 2, y - 4 * mm, label, fontSize=7, fillColor=INK2))
    mx = x0 + bw * min(max(score, 0), 100) / 100
    d.add(Rect(mx - 1.5, y - 1.5 * mm, 3, bh + 3 * mm, fillColor=INK, strokeColor=None))
    d.add(String(min(max(mx - 18, 0), W - 80), y + bh + 3 * mm, f"{score}/100 - {category}", fontSize=9, fontName="Helvetica-Bold", fillColor=INK))
    return d


def _hbars(rows: list[tuple[str, float, float]], value_fmt="{:.1f} / {:.0f}", label_w: float = 46 * mm) -> Drawing:
    """Horizontal bars (one series) against a light track showing each row's cap."""
    row_h, gap = 6.5 * mm, 1.6 * mm
    maxv = max([cap for _, _, cap in rows] + [1])
    plot_w = W - label_w - 26 * mm
    d = Drawing(W, len(rows) * row_h + 2)
    for i, (label, v, cap) in enumerate(rows):
        y = (len(rows) - 1 - i) * row_h + gap
        bh = row_h - 2 * gap
        d.add(String(0, y + bh / 2 - 3, _safe(label), fontSize=8, fillColor=INK))
        d.add(Rect(label_w, y, plot_w * cap / maxv, bh, fillColor=TRACK, strokeColor=None, rx=2, ry=2))
        if v > 0:
            d.add(Rect(label_w, y, max(plot_w * v / maxv, 2), bh, fillColor=SERIES, strokeColor=None, rx=2, ry=2))
        d.add(String(label_w + plot_w * max(cap, v) / maxv + 4, y + bh / 2 - 3, value_fmt.format(v, cap), fontSize=7.5, fillColor=INK2))
    return d


def _severity_bar(counts: Counter) -> Drawing:
    order = ["critical", "high", "medium", "low", "info"]
    total = sum(counts[s] for s in order) or 1
    d = Drawing(W, 16 * mm)
    x, y, h = 0, 8 * mm, 6 * mm
    for s in order:
        n = counts[s]
        if not n:
            continue
        w = W * n / total
        d.add(Rect(x, y, max(w - 2, 1), h, fillColor=SEV_COLOR[s], strokeColor=None))
        x += w
    lx = 0
    for s in order:  # legend: swatch + name + count (identity never colour-alone)
        d.add(Rect(lx, 1.5 * mm, 3 * mm, 3 * mm, fillColor=SEV_COLOR[s], strokeColor=None))
        label = f"{s.capitalize()}: {counts[s]}"
        d.add(String(lx + 4.2 * mm, 2 * mm, label, fontSize=7.5, fillColor=INK))
        lx += 30 * mm
    return d


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 8),
             ("LINEBELOW", (0, 0), (-1, -1), 0.4, GRID), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("TEXTCOLOR", (0, 0), (-1, 0), INK2)]
    t.setStyle(TableStyle(style))
    return t


def build_pdf(job: AnalysisResult) -> bytes:
    buf = io.BytesIO()
    is_file = bool(job.static_analysis and job.static_analysis.artifact != "android_apk")
    subject = job.app.name if is_file else job.app.package_name
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=_safe(f"Security report - {subject}"), author="Cyberneragallu File Security Analyzer")
    a, r, rep = job.app, job.risk_assessment, job.report
    st, dyn, gp = job.static_analysis, job.dynamic_analysis, job.google_play
    nt = rep.non_technical if rep else None
    story = []

    # ---- header
    story += [P("Cyberneragallu - AI-Assisted File Security Analyzer", SMALL), P(job.mode_label, H1),
              P(f"{a.name}  ·  {a.file_type}  ·  {a.size_bytes:,} bytes" if is_file else f"{a.name or '(no label)'}  ·  {a.package_name}  ·  v{a.version_name or '?'}", BODY),
              P(f"Analysis {job.analysis_id}  ·  {job.completed_at or job.created_at}  ·  "
                f"{'AI-assisted explanation (' + (rep.llm_model or '') + ')' if rep and rep.generated_by == 'llm' else 'Rule-based explanation'}", SMALL)]
    if job.input_note:
        story.append(P(job.input_note, SMALL))
    if job.status == "failed":
        story += [Spacer(1, 4 * mm), P(f"Analysis failed: {job.error}", BODY)]

    # ---- verdict
    if r:
        story += [Paragraph("Risk verdict", H2), _band(r.score, r.category)]
        if r.adjustment:
            story.append(Paragraph(f"<b>Why this category:</b> {escape(_safe(r.adjustment))}", BODY))
        if nt and nt.headline:
            story += [P(nt.headline, ParagraphStyle("hl", parent=BODY, fontName="Helvetica-Bold", fontSize=10.5, leading=14))]
        if nt and nt.summary:
            story.append(P(nt.summary))
        story.append(P(r.scoring_note, SMALL))

        # ---- charts
        wanted = FILE_CATS if is_file else APK_CATS
        cats = sorted(((k, CATEGORY_CAPS[k]) for k in wanted), key=lambda kv: -r.category_points.get(kv[0], 0))
        rows = [(CAT_LABEL.get(k, k), float(r.category_points.get(k, 0)), float(cap)) for k, cap in cats]
        story += [KeepTogether([Paragraph("Where the score comes from (points by category, against each category's cap)", H2), _hbars(rows)])]
        if r.contributions:
            top = sorted(r.contributions, key=lambda c: -c.points)[:10]
            maxp = max(c.points for c in top)
            crow = [(f"{c.evidence_id}  " + (c.title if len(c.title) <= 40 else c.title[:39] + "…"), c.points, maxp) for c in top]
            story += [KeepTogether([Paragraph("Top 10 individual contributions (points)", H2), _hbars(crow, "{:.1f}", label_w=82 * mm)])]

    findings = (st.findings if st else []) + (dyn.findings if dyn else []) + (gp.findings if gp else [])
    if findings:
        story += [KeepTogether([Paragraph(f"Findings by severity ({len(findings)} total)", H2), _severity_bar(Counter(f.severity for f in findings))])]

    # ---- key concerns
    if nt and nt.key_concerns:
        story.append(Paragraph("Key concerns", H2))
        story.append(_table([[P("Concern", CELL), P("Evidence", CELL)]] +
                            [[P(c.text, CELL), P(", ".join(c.evidence_ids), CELL)] for c in nt.key_concerns], [W * 0.8, W * 0.2]))
    if nt and nt.recommendations:
        story.append(Paragraph("Recommendations", H2))
        story += [P("• " + x) for x in nt.recommendations]

    # ---- identity
    if is_file:
        d = st.file_details or {}
        story.append(Paragraph("File identity", H2))
        idrows = [["File name", a.name], ["Format", a.file_type], ["Size", f"{a.size_bytes:,} bytes"], ["SHA-256", a.sha256], ["SHA-1", a.sha1],
                  ["MD5", a.md5], ["Static engine", st.engine]]
        story.append(_table([[P(k, CELL), P(v, CELL)] for k, v in idrows], [W * 0.25, W * 0.75], header=False))
        if d.get("summary"):
            story.append(Paragraph("File structure", H2))
            story.append(_table([[P(k, CELL), P(v, CELL)] for k, v in d["summary"]], [W * 0.3, W * 0.7], header=False))
        for t in d.get("tables", [])[:6]:
            cols = t.get("columns", [])
            if not cols:
                continue
            widths = [W / len(cols)] * len(cols)
            if len(cols) >= 3:  # give the free-text last column more room
                widths = [W * 0.22] + [W * 0.12] * (len(cols) - 2) + [W - W * 0.22 - W * 0.12 * (len(cols) - 2)]
            rows = t.get("rows", [])[:40]
            story.append(KeepTogether([Paragraph(t.get("title", ""), H2),
                                       _table([[P(c, CELL) for c in cols]] + [[P(f"{x:,}" if isinstance(x, int) else x, CELL) for x in r_] for r_ in rows], widths)]))
            if len(t.get("rows", [])) > 40:
                story.append(P(f"… {len(t['rows']) - 40} more rows in the JSON export.", SMALL))
        if d.get("strings_sample"):
            story.append(Paragraph("Notable strings (shown as data, never executed)", H2))
            story += [P(x[:150], SMALL) for x in d["strings_sample"][:30]]
    else:
      story.append(Paragraph("App identity", H2))
      idrows = [["App name", a.name], ["Package", a.package_name], ["Version", f"{a.version_name} ({a.version_code})"],
              ["SDK (min / target)", f"{a.min_sdk} / {a.target_sdk}"], ["File", f"{a.file_name}  ({a.size_bytes:,} bytes)"],
              ["SHA-256", a.sha256], ["Static engine", st.engine if st else "-"]]
      if st:
          c = st.certificate
          idrows += [["Signer", c.subject or "unsigned"], ["Cert SHA-256", c.sha256_fingerprint], ["Signature schemes", ", ".join(c.schemes)]]
      story.append(_table([[P(k, CELL), P(v, CELL)] for k, v in idrows], [W * 0.25, W * 0.75], header=False))

    # ---- google
    if job.google_verification_enabled:
        story.append(Paragraph("Google Play cross-verification", H2))
        story.append(P(f"Outcome: {gp.status.replace('_', ' ')}. {gp.message}"))
        comp = gp.comparison
        if comp:
            icon_cells = []
            ip = cache.icon_path(a.sha256)
            if ip:
                try:
                    from reportlab.platypus import Image
                    icon_cells = [Image(str(ip), 14 * mm, 14 * mm)]
                except Exception:  # icon format not readable by reportlab: skip the picture, keep the text
                    icon_cells = []
            rows = [[P("", CELL), P("Uploaded APK", CELL), P("Google Play candidate", CELL)],
                    [P("Name", CELL), P(comp.uploaded_name, CELL), P(comp.listing_name, CELL)],
                    [P("Package", CELL), P(comp.uploaded_package, CELL), P(comp.listing_package, CELL)],
                    [P("Developer / signer", CELL), P(comp.apk_certificate_subject, CELL), P(comp.listing_developer, CELL)],
                    [P("Name similarity", CELL), P(f"{comp.name_similarity:.2f}" if comp.name_similarity is not None else "-", CELL), P(comp.name_verdict, CELL)]]
            if icon_cells:
                rows.append([P("Icon", CELL), icon_cells[0], P(comp.icon_observations or comp.icon_assessment or "", CELL)])
            story.append(_table(rows, [W * 0.2, W * 0.4, W * 0.4]))
            story.append(P(comp.signing_certificate, SMALL))
        if nt and nt.identity_summary:
            story.append(P(nt.identity_summary))

    # ---- dynamic
    story.append(Paragraph("Dynamic analysis", H2))
    if dyn:
        story.append(P(f"Status: {dyn.status.replace('_', ' ')}{' via ' + dyn.provider if dyn.provider else ''}. {dyn.message}"))
        if dyn.findings:
            story.append(_table([[P("ID", CELL), P("Severity", CELL), P("Observation", CELL)]] +
                                [[P(f.evidence_id, CELL), P(f.severity, CELL), P(f.title, CELL)] for f in dyn.findings], [W * .12, W * .13, W * .75]))

    # ---- evidence appendix
    if findings:
        story.append(Paragraph("Evidence appendix", H2))
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        story.append(_table([[P("ID", CELL), P("Severity", CELL), P("Finding", CELL), P("Source", CELL)]] +
                            [[P(f.evidence_id, CELL), P(f.severity, CELL), P(f"{f.title} - {f.description}"[:400], CELL), P(f.source, CELL)]
                             for f in sorted(findings, key=lambda f: order.get(f.severity, 5))],
                            [W * .12, W * .11, W * .62, W * .15]))
    if st and st.permissions:
        sens = [p for p in st.permissions if p.sensitive]
        story.append(Paragraph(f"Permissions ({len(st.permissions)} requested, {len(sens)} sensitive)", H2))
        story.append(_table([[P("Permission", CELL), P("Protection", CELL), P("Meaning", CELL)]] +
                            [[P(p.short_name, CELL), P(p.protection_level, CELL), P(p.description, CELL)] for p in sens],
                            [W * .3, W * .15, W * .55]))

    # ---- limitations
    lims = (rep.limitations if rep else []) + (nt.not_performed if nt else [])
    if lims:
        story.append(Paragraph("Limitations and checks not performed", H2))
        story += [P("• " + x, SMALL) for x in dict.fromkeys(lims)]

    def footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(INK2)
        canvas.drawString(18 * mm, 9 * mm, _safe(f"{(subject or '')[:50]}  ·  SHA-256 {a.sha256[:16]}…  ·  static analysis indicates capability, not proven behaviour"))
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {_doc.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
