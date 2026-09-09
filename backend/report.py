"""Report Generator — PDF and HTML rendering for session analysis."""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)

import io
from typing import Any

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from jinja2 import Environment, select_autoescape


def generate_executive_pdf(session: dict[str, Any]) -> bytes:
    """Generate a high-level executive summary PDF."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    # Title
    story.append(Paragraph(f"VPN Analyzer - Executive Report", styles['Title']))
    story.append(Spacer(1, 12))

    # Session Info
    session_id = session.get("session_id", "Unknown")
    verdict = session.get("verdict", "Unknown")
    risk_score = session.get("risk_score", 0.0)
    
    story.append(Paragraph(f"<b>Session ID:</b> {session_id}", styles['Normal']))
    story.append(Paragraph(f"<b>Risk Verdict:</b> {verdict} (Score: {risk_score:.2f})", styles['Normal']))
    story.append(Spacer(1, 12))

    # Top Alerts
    story.append(Paragraph("<b>Top Security Findings:</b>", styles['Heading2']))
    hits = session.get("rule_hits", [])
    if hits:
        for hit in hits[:3]:
            story.append(Paragraph(f"• [{hit.get('severity')}] {hit.get('description')} - {hit.get('remediation')}", styles['Normal']))
    else:
        story.append(Paragraph("No security alerts triggered.", styles['Normal']))
        
    story.append(Spacer(1, 12))
    story.append(Paragraph("<b>Compliance Summary:</b>", styles['Heading2']))
    comp = session.get("compliance_summary", {})
    for baseline, status in comp.items():
        story.append(Paragraph(f"• {baseline.upper()}: {status}", styles['Normal']))

    doc.build(story)
    return buffer.getvalue()


def generate_technical_pdf(session: dict[str, Any]) -> bytes:
    """Generate a detailed technical PDF."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    # Title
    story.append(Paragraph(f"VPN Analyzer - Technical Report", styles['Title']))
    story.append(Spacer(1, 12))

    # Session Info
    story.append(Paragraph("<b>Metadata Analysis</b>", styles['Heading2']))
    
    data = [
        ["Field", "Value"],
        ["Session ID", str(session.get("session_id"))],
        ["IKE Version", str(session.get("ike_version"))],
        ["Auth Method", str(session.get("auth_method"))],
        ["Risk Score", f"{session.get('risk_score', 0.0):.2f}"],
        ["Verdict", session.get("verdict")],
    ]
    
    table = Table(data, hAlign='LEFT')
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
    ]))
    story.append(table)
    story.append(Spacer(1, 12))

    # Rule Hits
    story.append(Paragraph("<b>Rule Hits Detail</b>", styles['Heading2']))
    hits = session.get("rule_hits", [])
    if hits:
        hit_data = [["Rule ID", "Severity", "Description"]]
        for hit in hits:
            hit_data.append([str(hit.get("rule_id")), str(hit.get("severity")), str(hit.get("description"))])
            
        hit_table = Table(hit_data, hAlign='LEFT', colWidths=[60, 60, 300])
        hit_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('WORDWRAP', (0, 0), (-1, -1), True)
        ]))
        story.append(hit_table)
    else:
        story.append(Paragraph("No rule hits.", styles['Normal']))

    doc.build(story)
    return buffer.getvalue()


def generate_html_report(session: dict[str, Any]) -> str:
    """Generate an HTML report."""
    template_str = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>VPN Analyzer Report - {{ session.session_id }}</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; color: #333; }
            h1 { border-bottom: 2px solid #2c3e50; padding-bottom: 10px; }
            .badge { padding: 5px 10px; color: white; border-radius: 4px; font-weight: bold; }
            .critical { background-color: #e74c3c; }
            .warn { background-color: #f39c12; }
            .safe { background-color: #2ecc71; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; }
            th, td { padding: 12px; border: 1px solid #ddd; text-align: left; }
            th { background-color: #f4f6f8; }
        </style>
    </head>
    <body>
        <h1>VPN Analyzer Technical Report</h1>
        <p><strong>Session ID:</strong> {{ session.session_id }}</p>
        <p><strong>Risk Verdict:</strong> 
            <span class="badge {{ session.verdict | lower }}">{{ session.verdict }}</span>
        </p>
        <p><strong>Risk Score:</strong> {{ session.risk_score }}</p>
        
        <h2>Rule Hits</h2>
        {% if session.rule_hits %}
        <table>
            <tr><th>Rule ID</th><th>Severity</th><th>Description</th><th>Remediation</th></tr>
            {% for hit in session.rule_hits %}
            <tr>
                <td>{{ hit.rule_id }}</td>
                <td>{{ hit.severity }}</td>
                <td>{{ hit.description }}</td>
                <td>{{ hit.remediation }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}
        <p>No rule hits detected.</p>
        {% endif %}
    </body>
    </html>
    """
    env = Environment(autoescape=select_autoescape(['html', 'xml'], default_for_string=True))
    template = env.from_string(template_str)
    return template.render(session=session)
