import io
from datetime import datetime, timezone
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

class PDFReportGenerator:
    def __init__(self):
        pass

    def generate_pdf(self, stats: dict, recent_events: list) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom Styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=22,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=6
        )
        
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor("#475569"),
            spaceAfter=15
        )

        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            textColor=colors.HexColor("#1e293b"),
            spaceBefore=12,
            spaceAfter=8
        )

        normal_style = styles['Normal']

        elements = []

        # Title & Header
        elements.append(Paragraph("AI API SECURITY PLATFORM", title_style))
        elements.append(Paragraph(f"Executive Security Audit Report • Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", subtitle_style))
        elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#2563eb"), spaceAfter=15))

        # Executive Metrics Summary
        elements.append(Paragraph("1. Executive Summary", section_heading))
        
        metrics_data = [
            ["Metric", "Value", "Metric", "Value"],
            ["Total Requests Processed", str(stats.get("total_requests", 0)), "Threats Detected", str(stats.get("threats_detected", 0))],
            ["Blocked Requests", str(stats.get("blocked_requests", 0)), "Monitored Requests", str(stats.get("monitored_requests", 0))],
            ["Unique Client IPs", str(stats.get("unique_clients", 0)), "Overall Risk Status", "ELEVATED" if stats.get("threats_detected", 0) > 0 else "SAFE"]
        ]

        metrics_table = Table(metrics_data, colWidths=[140, 100, 140, 100])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('ALIGN', (1, 0), (1, -1), 'CENTER'),
            ('ALIGN', (3, 0), (3, -1), 'CENTER'),
        ]))
        elements.append(metrics_table)
        elements.append(Spacer(1, 15))

        # Threat Breakdown
        elements.append(Paragraph("2. Threat Classification Breakdown", section_heading))
        attack_types = stats.get("attack_types", {})
        
        breakdown_data = [["Attack Classification", "Count", "Risk Weight"]]
        for atk, cnt in attack_types.items():
            if atk != "NORMAL":
                breakdown_data.append([atk.replace("_", " "), str(cnt), "CRITICAL" if atk in ["SQL_INJECTION", "XSS", "COMMAND_INJECTION"] else "HIGH"])

        if len(breakdown_data) == 1:
            breakdown_data.append(["No Threats Logged", "0", "NONE"])

        breakdown_table = Table(breakdown_data, colWidths=[200, 140, 140])
        breakdown_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ]))
        elements.append(breakdown_table)
        elements.append(Spacer(1, 15))

        # Recent Events Table
        elements.append(Paragraph("3. Recent Security Audit Trail", section_heading))
        
        events_data = [["Timestamp", "Request ID", "Client IP", "Endpoint", "Type", "Risk", "Action"]]
        for evt in recent_events[:10]:
            ts = evt.get("timestamp", "")
            if ts and len(ts) > 19:
                ts = ts[11:19]
            events_data.append([
                ts,
                str(evt.get("request_id", ""))[:10],
                str(evt.get("ip_address", "")),
                str(evt.get("endpoint", ""))[:15],
                str(evt.get("attack_type", "")),
                str(evt.get("risk_score", 0)),
                str(evt.get("action", ""))
            ])

        if len(events_data) == 1:
            events_data.append(["N/A", "N/A", "N/A", "N/A", "N/A", "0", "ALLOW"])

        events_table = Table(events_data, colWidths=[65, 75, 80, 95, 85, 40, 50])
        events_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ]))
        elements.append(events_table)
        
        # Recommendations
        elements.append(Spacer(1, 15))
        elements.append(Paragraph("4. Security Recommendations", section_heading))
        rec_text = "• Enforce rate-limiting and IP blocklists for endpoints experiencing repeated risk spikes.<br/>" \
                   "• Review high confidence SQL Injection and XSS signature alerts for targeted application vulnerability remediations.<br/>" \
                   "• Maintain continuous AI anomaly model monitoring for evolving request rate patterns."
        elements.append(Paragraph(rec_text, normal_style))

        doc.build(elements)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
