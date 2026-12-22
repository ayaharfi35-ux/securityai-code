import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import get_settings
from app.models.analysis import Analysis
from app.models.project import Project
from app.models.vulnerability import Vulnerability
from app.services.ai_service import generate_analysis_executive_summary


SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#EF4444"),
    "HIGH": colors.HexColor("#F97316"),
    "MEDIUM": colors.HexColor("#EAB308"),
    "LOW": colors.HexColor("#38BDF8"),
    "INFO": colors.HexColor("#94A3B8"),
}


def compute_security_score(critical: int, high: int, medium: int, low: int, info: int) -> float:
    """Compute a 0-100 security score based on severity-weighted vulnerability counts.

    Formula: max(0.0, 100.0 - min(100.0, critical*15 + high*8 + medium*3 + low*1 + info*0.25))
    """
    penalty = critical * 15.0 + high * 8.0 + medium * 3.0 + low * 1.0 + info * 0.25
    return round(max(0.0, 100.0 - min(100.0, penalty)), 1)


def generate_analysis_pdf_report(
    project: Project,
    analysis: Analysis,
    vulnerabilities: list[Vulnerability],
) -> Path:
    """Generate a structured cybersecurity PDF report using ReportLab and return its path."""
    settings = get_settings()
    settings.ensure_storage_dirs()

    filename = f"securecode_report_project{project.id}_analysis{analysis.id}_{uuid.uuid4().hex[:8]}.pdf"
    output_path = Path(settings.REPORTS_DIR) / filename

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"SecureCode-AI Security Report - {project.name}",
        author="SecureCode-AI",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SecureTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "SecureSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SecureH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "SecureBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    small_style = ParagraphStyle(
        "SecureSmall",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#475569"),
    )

    elements = []

    # Branding Header
    elements.append(Paragraph("SecureCode-AI | Cybersecurity Assessment Report", title_style))
    elements.append(
        Paragraph(
            f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} | Defensive SAST, Secret & Dependency Audit",
            subtitle_style,
        )
    )

    # Project & Analysis Metadata Table
    analysis_date = (analysis.completed_at or analysis.created_at).strftime("%Y-%m-%d %H:%M UTC")
    score = compute_security_score(
        analysis.critical_count,
        analysis.high_count,
        analysis.medium_count,
        analysis.low_count,
        analysis.info_count,
    )
    meta_rows = [
        ["Project Name", project.name, "Analysis ID", f"#{analysis.id}"],
        ["Language", project.programming_language, "Analysis Date", analysis_date],
        ["Source Artifact", analysis.source_filename or "N/A", "Status", analysis.status],
        ["Total Findings", str(analysis.total_vulnerabilities), "Security Score", f"{score} / 100"],
    ]
    meta_table = Table(meta_rows, colWidths=[34 * mm, 55 * mm, 32 * mm, 55 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#E2E8F0")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(meta_table)
    elements.append(Spacer(1, 10))

    # Executive Summary
    scanners_used = [s for s in (analysis.selected_scanners or "").split(",") if s]
    counts = {
        "CRITICAL": analysis.critical_count,
        "HIGH": analysis.high_count,
        "MEDIUM": analysis.medium_count,
        "LOW": analysis.low_count,
        "INFO": analysis.info_count,
    }
    summary_text, _ = generate_analysis_executive_summary(
        project_name=project.name,
        total_findings=analysis.total_vulnerabilities,
        counts=counts,
        scanners_used=scanners_used or ["bandit"],
    )
    elements.append(Paragraph("Executive Security Summary", h2_style))
    elements.append(Paragraph(escape(summary_text), body_style))

    # Severity Distribution
    elements.append(Paragraph("Severity Distribution", h2_style))
    sev_rows = [
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "TOTAL"],
        [
            str(analysis.critical_count),
            str(analysis.high_count),
            str(analysis.medium_count),
            str(analysis.low_count),
            str(analysis.info_count),
            str(analysis.total_vulnerabilities),
        ],
    ]
    sev_table = Table(sev_rows, colWidths=[29 * mm] * 6)
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(sev_table)

    # Scanner Telemetry
    elements.append(Paragraph("Scanner Information", h2_style))
    try:
        scanner_status = json.loads(analysis.scanner_status) if analysis.scanner_status else {}
    except json.JSONDecodeError:
        scanner_status = {}
    if scanner_status:
        scanner_rows = [["Scanner", "Status", "Execution Mode", "Findings", "Notes"]]
        for name, info in scanner_status.items():
            scanner_rows.append(
                [
                    name,
                    str(info.get("status", "UNKNOWN")),
                    str(info.get("execution_mode", "local")),
                    str(info.get("findings_count", 0)),
                    (info.get("error") or "Clean execution")[:60],
                ]
            )
        scanner_table = Table(scanner_rows, colWidths=[26 * mm, 26 * mm, 28 * mm, 20 * mm, 76 * mm])
        scanner_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(scanner_table)
    else:
        elements.append(Paragraph(f"Selected scanners: {escape(', '.join(scanners_used))}", body_style))

    # Vulnerability Details
    elements.append(Paragraph("Vulnerability Findings & AI Remediation", h2_style))
    if not vulnerabilities:
        elements.append(Paragraph("No security vulnerabilities were detected during this analysis.", body_style))
    else:
        for idx, vuln in enumerate(vulnerabilities, start=1):
            elements.append(
                Paragraph(
                    f"<b>{idx}. [{escape(vuln.severity)}] {escape(vuln.title)}</b>",
                    body_style,
                )
            )
            elements.append(
                Paragraph(
                    f"File: <b>{escape(vuln.file_path or 'N/A')}</b> | Line: <b>{vuln.line_number or 'N/A'}</b> | "
                    f"CWE: <b>{escape(vuln.cwe_id or 'N/A')}</b> | Scanner: <b>{escape(vuln.scanner_name)}</b>",
                    small_style,
                )
            )
            elements.append(Paragraph(f"<b>Description:</b> {escape(vuln.description)}", small_style))
            if vuln.ai_suggestion:
                elements.append(
                    Paragraph(
                        f"<b>AI Explanation:</b> {escape(vuln.ai_suggestion.explanation)}",
                        small_style,
                    )
                )
                elements.append(
                    Paragraph(
                        f"<b>Remediation Recommendation:</b> {escape(vuln.ai_suggestion.suggested_fix)}",
                        small_style,
                    )
                )
            elif vuln.recommendation:
                elements.append(
                    Paragraph(
                        f"<b>Remediation Recommendation:</b> {escape(vuln.recommendation)}",
                        small_style,
                    )
                )
            elements.append(Spacer(1, 7))

    # Analysis Limitations & Disclaimer
    elements.append(Paragraph("Analysis Limitations & Disclaimer", h2_style))
    elements.append(
        Paragraph(
            "Automated static analysis, secret scanning, and dependency checks identify known patterns and advisories but cannot guarantee the absence of all security flaws, business logic issues, or runtime misconfigurations. "
            "All AI-generated explanations and suggested fixes are defensive recommendations that require human developer and security review prior to deployment.",
            small_style,
        )
    )

    doc.build(elements)
    return output_path
