"""Report Generator — PDF and HTML rendering for session analysis."""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)

import io
import os
from typing import Any, List, Union
from datetime import datetime

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image as RLImage
from reportlab.lib import colors
from jinja2 import Environment, select_autoescape

from rules import threat_matrix

LOGO_BADGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "public", "logo-badge.png")

def _get_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='CoverTitle', fontName='Helvetica-Bold', fontSize=28, textColor=colors.HexColor("#1e293b"), alignment=1, spaceAfter=20))
    styles.add(ParagraphStyle(name='CoverSub', fontName='Helvetica', fontSize=14, textColor=colors.HexColor("#64748b"), alignment=1, spaceAfter=40))
    styles.add(ParagraphStyle(name='SectionHeader', fontName='Helvetica-Bold', fontSize=14, textColor=colors.HexColor("#0f172a"), spaceBefore=15, spaceAfter=10))
    styles.add(ParagraphStyle(name='NormalText', fontName='Helvetica', fontSize=10, textColor=colors.HexColor("#334155"), spaceAfter=6))
    styles.add(ParagraphStyle(name='AlertText', fontName='Helvetica-Bold', fontSize=10, textColor=colors.HexColor("#ef4444"), spaceAfter=6))
    return styles

def _build_session_details(session: dict[str, Any], styles, story):
    """Helper to append detailed session stats to a report."""
    story.append(Paragraph(f"Session Metadata: {session.get('session_id', 'Unknown')}", styles['SectionHeader']))
    
    # Overview Table
    v_color = colors.HexColor("#ef4444") if session.get("verdict") == "CRITICAL" else (colors.HexColor("#f59e0b") if session.get("verdict") == "WARN" else colors.HexColor("#22c55e"))
    
    data = [
        ["Attribute", "Value", "Attribute", "Value"],
        ["Timestamp", session.get("timestamp", "N/A"), "Target", f"{session.get('src_ip', 'Any')} -> {session.get('dst_ip', 'Any')}"],
        ["IKE Version", f"IKEv{session.get('ike_version', '?')}", "Auth Method", session.get("auth_method", "Unknown")],
        ["Exchange Type", session.get("exchange_type", "N/A"), "NAT-T Active", str(session.get("nat_t_detected", False))],
        ["Risk Score", f"{session.get('risk_score', 0.0):.2f}", "Verdict", session.get("verdict", "UNKNOWN")],
    ]
    
    t = Table(data, colWidths=[100, 150, 100, 150])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BACKGROUND', (0, 1), (0, -1), colors.HexColor("#f1f5f9")),
        ('BACKGROUND', (2, 1), (2, -1), colors.HexColor("#f1f5f9")),
        ('TEXTCOLOR', (3, -1), (3, -1), v_color),
        ('FONTNAME', (3, -1), (3, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))

    # ML & Feature Extractions
    story.append(Paragraph("AI & Machine Learning Telemetry", styles['SectionHeader']))
    ml_data = [
        ["Telemetry Vector", "Analysis Output"],
        ["IKE Anomaly (Model A)", f"{(session.get('ike_anomaly_score') if session.get('ike_anomaly_score') is not None else 0.0):.2f} / 1.0 (1D-CNN)"],
        ["ESP Heuristics (Model B)", f"Penalty: {(session.get('esp_penalty') if session.get('esp_penalty') is not None else 0.0):.2f} (XGBoost)"],
        ["Cipher Inference (Model C)", "Extracted from Flow Telemetry"],
        ["AI Confidence Score", f"{(session.get('ai_confidence') if session.get('ai_confidence') is not None else 0.5):.2f} / 1.0"],
        ["Retransmission Count", str(session.get("retransmit_count", 0))],
        ["Proposals Count", str(len(session.get("proposals") or []))],
    ]
    ml_t = Table(ml_data, colWidths=[200, 300])
    ml_t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#334155")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(ml_t)
    story.append(Spacer(1, 15))

    # Threat Matrix
    story.append(Paragraph("Threat Matrix (MITRE ATT&CK Mapping)", styles['SectionHeader']))
    hits = session.get("rule_hits", [])
    matrix = threat_matrix.build_matrix(hits)
    if matrix:
        tm_data = [["Tactic", "Severity", "Rule Hits"]]
        for row in matrix:
            tactic = row.get("tactic", "Unknown")
            sev = row.get("severity", "INFO")
            r_hits = ", ".join([h.get("rule_id", "") for h in row.get("hits", [])])
            tm_data.append([tactic, sev, r_hits])
            
        tm_table = Table(tm_data, colWidths=[150, 70, 280])
        tm_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        
        # Color code severities
        for i, row in enumerate(matrix, start=1):
            sev = row.get("severity", "")
            scolor = colors.HexColor("#ef4444") if sev == "CRITICAL" else (colors.HexColor("#f59e0b") if sev == "HIGH" else colors.HexColor("#3b82f6"))
            tm_table.setStyle(TableStyle([('TEXTCOLOR', (1, i), (1, i), scolor)]))
            
        story.append(tm_table)
    else:
        story.append(Paragraph("No adversarial tactics identified for this session.", styles['NormalText']))
    
    story.append(Spacer(1, 15))

    # Rule Hits
    story.append(Paragraph("Deterministic Threat Signatures (Rule Hits)", styles['SectionHeader']))
    if hits:
        hit_data = [["Rule", "Severity", "Description"]]
        for hit in hits:
            hit_data.append([str(hit.get("rule_id")), str(hit.get("severity")), str(hit.get("description"))])
            
        hit_table = Table(hit_data, colWidths=[50, 70, 380])
        hit_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#7f1d1d")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        
        # Color code severities
        for i, hit in enumerate(hits, start=1):
            sev = hit.get("severity", "")
            scolor = colors.HexColor("#ef4444") if sev == "CRITICAL" else (colors.HexColor("#f59e0b") if sev == "HIGH" else colors.HexColor("#3b82f6"))
            hit_table.setStyle(TableStyle([('TEXTCOLOR', (1, i), (1, i), scolor)]))
            
        story.append(hit_table)
    else:
        story.append(Paragraph("No adversarial signatures or rule hits detected for this session.", styles['NormalText']))
    
    story.append(Spacer(1, 20))

def generate_technical_pdf(session: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = _get_styles()
    story = []

    if os.path.exists(LOGO_BADGE_PATH):
        story.append(RLImage(LOGO_BADGE_PATH, width=48, height=48))
        story.append(Spacer(1, 10))

    story.append(Paragraph("Aviceda", styles['CoverTitle']))
    story.append(Paragraph("Deep Technical Assessment Report", styles['CoverSub']))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC", styles['NormalText']))
    story.append(Spacer(1, 20))

    _build_session_details(session, styles, story)

    doc.build(story)
    return buffer.getvalue()

def generate_batch_pdf(sessions: list[dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = _get_styles()
    story = []

    story.append(Spacer(1, 40))
    if os.path.exists(LOGO_BADGE_PATH):
        story.append(RLImage(LOGO_BADGE_PATH, width=64, height=64))
        story.append(Spacer(1, 15))
    story.append(Paragraph("Aviceda", styles['CoverTitle']))
    story.append(Paragraph("Global Batch Assessment Report", styles['CoverSub']))
    story.append(Paragraph(f"Targets Assessed: {len(sessions)}", styles['CoverSub']))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC", styles['NormalText']))
    story.append(PageBreak())

    for idx, session in enumerate(sessions):
        _build_session_details(session, styles, story)
        if idx < len(sessions) - 1:
            story.append(PageBreak())

    doc.build(story)
    return buffer.getvalue()

def generate_executive_pdf(session: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)
    styles = _get_styles()
    story = []

    if os.path.exists(LOGO_BADGE_PATH):
        story.append(RLImage(LOGO_BADGE_PATH, width=48, height=48))
        story.append(Spacer(1, 10))

    story.append(Paragraph("Aviceda", styles['CoverTitle']))
    story.append(Paragraph("Executive Summary Report", styles['CoverSub']))
    
    story.append(Paragraph("Assessment Overview", styles['SectionHeader']))
    story.append(Paragraph(f"This report outlines the security posture of IPsec connection <b>{session.get('session_id')}</b>.", styles['NormalText']))
    story.append(Paragraph(f"Target Infrastructure: <b>{session.get('src_ip', 'Any')}</b> connecting to <b>{session.get('dst_ip', 'Any')}</b>.", styles['NormalText']))
    
    verdict = session.get("verdict", "Unknown")
    risk_score = session.get("risk_score", 0.0)
    story.append(Paragraph(f"Final Risk Verdict: <b>{verdict}</b> (Score: {risk_score:.2f} / 1.0)", styles['AlertText'] if verdict in ['CRITICAL', 'WARN'] else styles['NormalText']))
    story.append(Spacer(1, 15))
    
    story.append(Paragraph("Primary Security Findings", styles['SectionHeader']))
    hits = session.get("rule_hits", [])
    if hits:
        for hit in hits[:5]:
            story.append(Paragraph(f"• <b>[{hit.get('severity')}]</b> {hit.get('description')}<br/>  <i>Remediation: {hit.get('remediation')}</i>", styles['NormalText']))
    else:
        story.append(Paragraph("No critical security findings. The connection meets baseline requirements.", styles['NormalText']))
        
    story.append(Spacer(1, 15))
    story.append(Paragraph("Compliance Summary (NIST SP 800-77 rev1)", styles['SectionHeader']))
    comp = session.get("compliance_summary", {})
    if not comp:
        story.append(Paragraph("No compliance data available.", styles['NormalText']))
    else:
        for baseline, status in comp.items():
            status_color = "#ef4444" if "FAIL" in status else "#22c55e"
            story.append(Paragraph(f"• {baseline.upper()}: <font color='{status_color}'><b>{status}</b></font>", styles['NormalText']))

    doc.build(story)
    return buffer.getvalue()

def generate_html_report(session: dict[str, Any]) -> str:
    matrix = threat_matrix.build_matrix(session.get("rule_hits", []))
    template_str = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Aviceda - {{ session.session_id }}</title>
        <style>
            :root { --bg: #0f172a; --card: #1e293b; --text: #f8fafc; --muted: #94a3b8; --border: #334155; --primary: #3b82f6; --danger: #ef4444; --warn: #f59e0b; --safe: #22c55e; }
            body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background-color: var(--bg); color: var(--text); margin: 0; padding: 40px; line-height: 1.5; }
            .container { max-width: 900px; margin: 0 auto; }
            .header { border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 30px; }
            h1 { font-size: 24px; margin: 0 0 10px 0; color: #fff; }
            .subtitle { color: var(--muted); font-size: 14px; margin: 0; font-family: monospace; }
            .card { background-color: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1); }
            .card h2 { font-size: 16px; margin: 0 0 15px 0; color: var(--primary); text-transform: uppercase; letter-spacing: 0.05em; }
            .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }
            .stat { display: flex; flex-direction: column; }
            .stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; font-weight: bold; margin-bottom: 4px; }
            .stat-value { font-size: 14px; font-weight: 500; font-family: monospace; }
            .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; text-transform: uppercase; }
            .badge.critical { background-color: rgba(239, 68, 68, 0.2); color: var(--danger); border: 1px solid var(--danger); }
            .badge.warn { background-color: rgba(245, 158, 11, 0.2); color: var(--warn); border: 1px solid var(--warn); }
            .badge.safe { background-color: rgba(34, 197, 94, 0.2); color: var(--safe); border: 1px solid var(--safe); }
            table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
            th, td { padding: 12px; border-bottom: 1px solid var(--border); text-align: left; }
            th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
            tr:hover { background-color: rgba(255, 255, 255, 0.02); }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>IPsec Assessment Report</h1>
                <p class="subtitle">Session: {{ session.session_id }} | Target: {{ session.src_ip }} &rarr; {{ session.dst_ip }}</p>
            </div>
            
            <div class="card">
                <h2>Overview & Telemetry</h2>
                <div class="grid">
                    <div class="stat"><span class="stat-label">Verdict</span><span class="stat-value"><span class="badge {{ session.verdict | lower }}">{{ session.verdict }}</span></span></div>
                    <div class="stat"><span class="stat-label">Risk Score</span><span class="stat-value">{{ "%.2f"|format(session.risk_score|float) }} / 1.0</span></div>
                    <div class="stat"><span class="stat-label">AI Confidence Score</span><span class="stat-value">{{ "%.2f"|format(session.ai_confidence|default(0.5)|float) }} / 1.0</span></div>
                    <div class="stat"><span class="stat-label">IKE Version</span><span class="stat-value">v{{ session.ike_version }}</span></div>
                    <div class="stat"><span class="stat-label">Exchange Type</span><span class="stat-value">{{ session.exchange_type or 'N/A' }}</span></div>
                </div>
            </div>
            
            <div class="card">
                <h2>Threat Matrix (MITRE ATT&CK Mapping)</h2>
                {% if matrix %}
                <table>
                    <tr><th>Tactic</th><th>Severity</th><th>Rule Hits</th></tr>
                    {% for row in matrix %}
                    <tr>
                        <td><strong>{{ row.tactic }}</strong></td>
                        <td><span class="badge {{ row.severity | lower }}">{{ row.severity }}</span></td>
                        <td style="font-family: monospace;">
                            {% for hit in row.hits %}
                                {{ hit.rule_id }}{% if not loop.last %}, {% endif %}
                            {% endfor %}
                        </td>
                    </tr>
                    {% endfor %}
                </table>
                {% else %}
                <p style="color: var(--muted); font-size: 13px; font-style: italic;">No adversarial tactics identified.</p>
                {% endif %}
            </div>

            <div class="card">
                <h2>Threat Signatures</h2>
                {% if session.rule_hits %}
                <table>
                    <tr><th>Rule ID</th><th>Severity</th><th>Description</th></tr>
                    {% for hit in session.rule_hits %}
                    <tr>
                        <td style="font-family: monospace;">{{ hit.rule_id }}</td>
                        <td><span class="badge {{ hit.severity | lower }}">{{ hit.severity }}</span></td>
                        <td><strong>{{ hit.description }}</strong><br/><span style="color: var(--muted); font-size: 11px;">Fix: {{ hit.remediation }}</span></td>
                    </tr>
                    {% endfor %}
                </table>
                {% else %}
                <p style="color: var(--muted); font-size: 13px; font-style: italic;">No adversarial signatures detected.</p>
                {% endif %}
            </div>
        </div>
    </body>
    </html>
    """
    env = Environment(autoescape=select_autoescape(['html', 'xml'], default_for_string=True))
    template = env.from_string(template_str)
    return template.render(session=session, matrix=matrix)
