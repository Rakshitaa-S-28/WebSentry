"""PDF (ReportLab) and structured JSON report builders for WebSentry Phase 7.

Security guarantees:
- All text rendered into ReportLab ``Paragraph`` nodes is XML-escaped via
  ``xml.sax.saxutils.escape`` so untrusted scanner output cannot break or
  inject PDF layout markup.
- All descriptions, evidence, notes, and target strings pass through
  ``redact_secrets`` before serialization.
- Never includes absolute server filesystem paths, MongoDB URIs, JWT secrets,
  or API keys.
- Reflects strictly stored assessment & finding records — never fabricates data.
"""

from __future__ import annotations

import io
import re
from typing import Any
from xml.sax.saxutils import escape

from app.utils.secret_redaction import redact_secrets

SEVERITY_ORDER: tuple[str, ...] = (
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
)

_REF_PATTERNS = (
    ("cves", re.compile(r"\bCVE-\d{4}-\d{4,}\b")),
    ("cwes", re.compile(r"\bCWE-\d+\b")),
    ("ghsas", re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)),
    ("wascs", re.compile(r"\bWASC-\d+\b")),
)

_LIMITATIONS_TEXT = (
    "This report reflects automated and static/passive security analysis results "
    "stored at generation time. Automated tools cannot guarantee detection of all "
    "vulnerabilities, business-logic flaws, or runtime-only misconfigurations. "
    "Manual security review and authorized re-testing are recommended prior to "
    "production deployment. Sensitive values in evidence excerpts are redacted."
)


def compute_severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in findings:
        sev = str(item.get("severity", "Informational"))
        if sev in counts:
            counts[sev] += 1
        else:
            counts["Informational"] += 1
    return counts


def extract_references(finding: dict[str, Any]) -> dict[str, list[str]]:
    haystack = "\n".join(
        [
            str(finding.get("title", "")),
            str(finding.get("category", "")),
            str(finding.get("description", "")),
            str(finding.get("evidence", "")),
        ]
    )
    refs: dict[str, list[str]] = {}
    for key, pattern in _REF_PATTERNS:
        matches = sorted(set(pattern.findall(haystack)))
        if matches:
            refs[key] = matches
    return refs


def sort_findings_by_severity(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    return sorted(
        findings,
        key=lambda f: (
            rank.get(str(f.get("severity", "Informational")), 99),
            str(f.get("title", "")).lower(),
        ),
    )


def _safe_target_display(assessment: dict[str, Any]) -> str:
    meta = assessment.get("input_metadata") or {}
    if isinstance(meta, dict) and meta.get("display_name"):
        return redact_secrets(str(meta["display_name"]))
    return redact_secrets(str(assessment.get("input_reference", "")))


def _sanitize_explanation(raw_explanation: Any) -> dict[str, Any]:
    """Redact and normalize an attached educational explanation object."""
    if not isinstance(raw_explanation, dict) or not raw_explanation.get(
        "explanation_available"
    ):
        return {
            "summary": "",
            "why_it_matters": "",
            "potential_impact": "",
            "recommended_remediation": "",
            "references": [],
            "explanation_available": False,
        }
    raw_refs = raw_explanation.get("references")
    refs = (
        [redact_secrets(str(ref)) for ref in raw_refs if str(ref).strip()]
        if isinstance(raw_refs, list)
        else []
    )
    return {
        "summary": redact_secrets(str(raw_explanation.get("summary", ""))),
        "why_it_matters": redact_secrets(str(raw_explanation.get("why_it_matters", ""))),
        "potential_impact": redact_secrets(
            str(raw_explanation.get("potential_impact", ""))
        ),
        "recommended_remediation": redact_secrets(
            str(raw_explanation.get("recommended_remediation", ""))
        ),
        "references": refs,
        "explanation_available": True,
    }


def _sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": str(finding.get("finding_id", "")),
        "title": redact_secrets(str(finding.get("title", ""))),
        "severity": str(finding.get("severity", "Informational")),
        "status": str(finding.get("status", "open")),
        "category": redact_secrets(str(finding.get("category", ""))),
        "source": str(finding.get("source", "")),
        "affected_component": redact_secrets(str(finding.get("affected_component", ""))),
        "description": redact_secrets(str(finding.get("description", ""))),
        "evidence": redact_secrets(str(finding.get("evidence", ""))),
        "remediation": redact_secrets(str(finding.get("remediation", ""))),
        "references": extract_references(finding),
        "detected_at": finding.get("detected_at"),
        "updated_at": finding.get("updated_at"),
        "triage_note": redact_secrets(str(finding["triage_note"]))
        if finding.get("triage_note")
        else None,
        "explanation": _sanitize_explanation(finding.get("explanation")),
    }


def build_json_report_payload(
    *,
    report_id: str,
    generated_at: str,
    assessment: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build the documented, consistent JSON report export payload."""
    ordered = sort_findings_by_severity(findings)
    counts = compute_severity_counts(ordered)
    sanitized_findings = [_sanitize_finding(f) for f in ordered]
    scanners_used = sorted({f["source"] for f in sanitized_findings if f["source"]})
    if not scanners_used and assessment.get("scanner_name"):
        scanners_used = [str(assessment["scanner_name"])]

    duration_ms = assessment.get("duration_ms")
    target_display = _safe_target_display(assessment)
    asm_status = str(assessment.get("status", "unknown"))
    coverage = assessment.get("scan_coverage")
    if not isinstance(coverage, dict):
        coverage = None

    if asm_status != "completed":
        summary_text = (
            f"WebSentry assessment ({assessment.get('assessment_type', 'unknown')}) "
            f"for '{target_display}' has status '{asm_status}' and did NOT complete a "
            f"full security scan. {len(sanitized_findings)} finding(s) are currently recorded."
        )
    elif len(sanitized_findings) == 0:
        summary_text = (
            f"WebSentry security assessment ({assessment.get('assessment_type', 'unknown')}) "
            f"for '{target_display}' completed with 0 findings identified within the executed "
            f"assessment scope. This does not prove the target is vulnerability-free."
        )
    else:
        summary_text = (
            f"WebSentry security assessment ({assessment.get('assessment_type', 'unknown')}) "
            f"for '{target_display}' completed and recorded {len(sanitized_findings)} finding(s): "
            f"{counts['Critical']} Critical, {counts['High']} High, "
            f"{counts['Medium']} Medium, {counts['Low']} Low, "
            f"{counts['Informational']} Informational."
        )

    return {
        "schema_version": "1.0",
        "report": {
            "report_id": report_id,
            "format": "json",
            "generated_at": generated_at,
            "platform": "WebSentry",
            "report_valid": asm_status == "completed",
        },
        "assessment": {
            "assessment_id": assessment.get("assessment_id"),
            "assessment_type": assessment.get("assessment_type"),
            "input_type": assessment.get("input_type"),
            "target": target_display,
            "status": asm_status,
            "target_authorized": bool(assessment.get("target_authorized")),
            "created_at": assessment.get("created_at"),
            "started_at": assessment.get("started_at"),
            "completed_at": assessment.get("completed_at"),
            "duration_ms": duration_ms,
            "findings_count": len(sanitized_findings),
            "scan_coverage": coverage,
        },
        "scanner": {
            "primary_engine": assessment.get("scanner_name"),
            "engines_used": scanners_used,
        },
        "executive_summary": summary_text,
        "severity_summary": counts,
        "findings": sanitized_findings,
        "limitations": _LIMITATIONS_TEXT,
        "generated_at": generated_at,
    }


def _xml_text(value: Any) -> str:
    return escape(redact_secrets(str(value or ""))).replace("\n", "<br/>")


def generate_pdf_bytes(
    *,
    report_id: str,
    generated_at: str,
    assessment: dict[str, Any],
    findings: list[dict[str, Any]],
) -> bytes:
    """Render a clean, branded, readable WebSentry security report PDF."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    payload = build_json_report_payload(
        report_id=report_id,
        generated_at=generated_at,
        assessment=assessment,
        findings=findings,
    )
    asm = payload["assessment"]
    counts = payload["severity_summary"]
    sanitized_findings = payload["findings"]
    engines_label = ", ".join(payload["scanner"]["engines_used"]) or "—"

    navy = colors.HexColor("#0B1220")
    slate = colors.HexColor("#14243A")
    blue = colors.HexColor("#3988ED")
    cyan = colors.HexColor("#42C6D9")
    border_col = colors.HexColor("#CBD5E1")
    muted = colors.HexColor("#475569")
    sev_colors = {
        "Critical": colors.HexColor("#B91C1C"),
        "High": colors.HexColor("#C2410C"),
        "Medium": colors.HexColor("#A16207"),
        "Low": colors.HexColor("#1D4ED8"),
        "Informational": colors.HexColor("#475569"),
    }

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "WSTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.white,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "WSSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=13,
        textColor=colors.HexColor("#D6E3FF"),
    )
    h2_style = ParagraphStyle(
        "WSH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=navy,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "WSBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=4,
    )
    label_style = ParagraphStyle(
        "WSLabel",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
        textColor=muted,
    )
    mono_style = ParagraphStyle(
        "WSMono",
        parent=styles["Code"],
        fontSize=7.5,
        leading=10.5,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        borderPadding=6,
        spaceBefore=3,
        spaceAfter=5,
    )
    finding_title_style = ParagraphStyle(
        "WSFindingTitle",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=14,
        textColor=navy,
        spaceBefore=8,
        spaceAfter=2,
    )
    edu_heading_style = ParagraphStyle(
        "WSEduHeading",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=slate,
        spaceBefore=6,
        spaceAfter=2,
    )
    edu_body_style = ParagraphStyle(
        "WSEduBody",
        parent=body_style,
        leftIndent=8,
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
        spaceAfter=3,
    )

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"WebSentry Security Report {report_id}",
        author="WebSentry",
    )

    story: list[Any] = []

    # 1. Branded header banner
    banner_table = Table(
        [
            [Paragraph("WebSentry — Security Assessment Report", title_style)],
            [
                Paragraph(
                    f"Report ID: {_xml_text(report_id)} &nbsp;|&nbsp; Generated: {_xml_text(generated_at)}",
                    subtitle_style,
                )
            ],
        ],
        colWidths=[doc.width],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("LINEBELOW", (0, -1), (-1, -1), 3, blue),
                ("TOPPADDING", (0, 0), (-1, 0), 14),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 12),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
            ]
        )
    )
    story.append(banner_table)
    story.append(Spacer(1, 10))

    # 2. Assessment Metadata Table
    duration_label = (
        f"{asm['duration_ms']} ms" if asm["duration_ms"] is not None else "—"
    )
    meta_rows = [
        ["Assessment ID", str(asm["assessment_id"] or "—"), "Status", str(asm["status"] or "—")],
        ["Assessment Type", str(asm["assessment_type"] or "—"), "Input Type", str(asm["input_type"] or "—")],
        ["Target / Artifact", _xml_text(asm["target"]), "Duration", duration_label],
        ["Scanner Engine(s)", _xml_text(engines_label), "Total Findings", str(asm["findings_count"])],
    ]
    meta_table = Table(
        [
            [
                Paragraph(f"<b>{r[0]}</b>", label_style),
                Paragraph(r[1], body_style),
                Paragraph(f"<b>{r[2]}</b>", label_style),
                Paragraph(r[3], body_style),
            ]
            for r in meta_rows
        ],
        colWidths=[32 * mm, 63 * mm, 30 * mm, 53 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F8FAFC")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)

    # 3. Executive Summary
    story.append(Paragraph("Executive Summary", h2_style))
    story.append(Paragraph(_xml_text(payload["executive_summary"]), body_style))

    # 4. Severity Distribution Table
    story.append(Paragraph("Severity Distribution", h2_style))
    sev_table = Table(
        [
            list(SEVERITY_ORDER),
            [str(counts[sev]) for sev in SEVERITY_ORDER],
        ],
        colWidths=[doc.width / 5.0] * 5,
    )
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), slate),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("FONTSIZE", (0, 1), (-1, 1), 13),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, border_col),
                ("TEXTCOLOR", (0, 1), (0, 1), sev_colors["Critical"]),
                ("TEXTCOLOR", (1, 1), (1, 1), sev_colors["High"]),
                ("TEXTCOLOR", (2, 1), (2, 1), sev_colors["Medium"]),
                ("TEXTCOLOR", (3, 1), (3, 1), sev_colors["Low"]),
                ("TEXTCOLOR", (4, 1), (4, 1), sev_colors["Informational"]),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(sev_table)

    # 5. Detailed Findings
    story.append(Paragraph("Detailed Vulnerability Findings", h2_style))
    coverage = asm.get("scan_coverage")
    if isinstance(coverage, dict) and coverage.get("warnings"):
        for warn in coverage["warnings"]:
            story.append(Paragraph(f"<b>Coverage Notice:</b> {_xml_text(warn)}", label_style))
    if not sanitized_findings:
        empty_copy = (
            "No vulnerabilities were identified within the executed assessment scope. "
            "Automated analysis cannot guarantee complete coverage, and zero findings "
            "does not prove the target is vulnerability-free."
            if asm["status"] == "completed"
            else f"Assessment status is '{asm['status']}'; no completed scan findings are available."
        )
        story.append(Paragraph(_xml_text(empty_copy), body_style))
    else:
        for idx, item in enumerate(sanitized_findings, start=1):
            sev = item["severity"]
            sev_hex = sev_colors.get(sev, muted).hexval()[2:]
            story.append(
                Paragraph(
                    f"{idx}. {_xml_text(item['title'])} "
                    f"&nbsp;<font color='#{sev_hex}'><b>[{_xml_text(sev)}]</b></font>",
                    finding_title_style,
                )
            )
            refs = item.get("references") or {}
            ref_parts = [
                f"{k.upper()}: {', '.join(v)}" for k, v in refs.items() if v
            ]
            meta_line = (
                f"<b>Status:</b> {_xml_text(item['status'])} &nbsp;|&nbsp; "
                f"<b>Source:</b> {_xml_text(item['source'])} &nbsp;|&nbsp; "
                f"<b>Asset:</b> {_xml_text(item['affected_component'])}"
            )
            story.append(Paragraph(meta_line, label_style))
            if ref_parts:
                story.append(
                    Paragraph(f"<b>References:</b> {_xml_text(' | '.join(ref_parts))}", label_style)
                )
            story.append(
                Paragraph(f"<b>Description:</b> {_xml_text(item['description'])}", body_style)
            )
            if item["evidence"]:
                story.append(Paragraph("<b>Evidence (Redacted):</b>", label_style))
                story.append(Paragraph(_xml_text(item["evidence"]), mono_style))
            remediation_text = (
                item["remediation"]
                or "No automated remediation guidance was provided by the scanner."
            )
            story.append(
                Paragraph(f"<b>Remediation:</b> {_xml_text(remediation_text)}", body_style)
            )
            if item.get("triage_note"):
                story.append(
                    Paragraph(f"<b>Triage Note:</b> {_xml_text(item['triage_note'])}", label_style)
                )
            explanation = item.get("explanation")
            if isinstance(explanation, dict) and explanation.get("explanation_available"):
                story.append(
                    Paragraph(
                        "<font color='#3988ED'><b>Educational Context</b></font> "
                        "<font color='#64748B'>(supplementary guidance — separate from scanner evidence)</font>",
                        edu_heading_style,
                    )
                )
                if explanation.get("summary"):
                    story.append(
                        Paragraph(
                            f"<b>Explanation:</b> {_xml_text(explanation['summary'])}",
                            edu_body_style,
                        )
                    )
                if explanation.get("why_it_matters"):
                    story.append(
                        Paragraph(
                            f"<b>Why It Matters:</b> {_xml_text(explanation['why_it_matters'])}",
                            edu_body_style,
                        )
                    )
                if explanation.get("potential_impact"):
                    story.append(
                        Paragraph(
                            f"<b>Potential Impact:</b> {_xml_text(explanation['potential_impact'])}",
                            edu_body_style,
                        )
                    )
                if explanation.get("recommended_remediation"):
                    story.append(
                        Paragraph(
                            f"<b>Recommended Remediation:</b> {_xml_text(explanation['recommended_remediation'])}",
                            edu_body_style,
                        )
                    )
                exp_refs = explanation.get("references") or []
                if exp_refs:
                    refs_html = "<br/>".join(f"• {_xml_text(ref)}" for ref in exp_refs)
                    story.append(
                        Paragraph(
                            f"<b>References:</b><br/>{refs_html}",
                            edu_body_style,
                        )
                    )
            story.append(HRFlowable(width="100%", thickness=0.5, color=border_col, spaceAfter=4))

    # 6. Limitations & Disclaimers
    story.append(Spacer(1, 8))
    story.append(Paragraph("Limitations & Disclaimer", h2_style))
    story.append(Paragraph(_xml_text(_LIMITATIONS_TEXT), label_style))

    def _draw_footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setStrokeColor(cyan)
        canvas.setLineWidth(0.75)
        canvas.line(16 * mm, 12 * mm, A4[0] - 16 * mm, 12 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(muted)
        canvas.drawString(16 * mm, 8 * mm, f"WebSentry Security Report · {report_id}")
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return buffer.getvalue()
