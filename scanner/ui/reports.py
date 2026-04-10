"""
AegisUSB UI: Forensic Report Generation and Export.

Handles the generation of high-fidelity PDF reports and provides stubs for
exporting forensic metadata to external systems like SIEMs.
"""
import os
import logging
from datetime import datetime
from typing import List
from ..core.device import USBDevice

log = logging.getLogger("scanner")

class ReportGenerator:
    """
    Service for generating formal forensic documentation.
    
    Orchestrates the creation of portable reports (PDF) and the integration
    with enterprise security monitoring infrastructures.
    """

    @staticmethod
    def generate_pdf(devices: List[USBDevice], output_path: str):
        """Generate a high-fidelity PDF forensic report."""
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        except ImportError:
            log.error("ReportLab not found. PDF generation failed.")
            return False

        try:
            doc = SimpleDocTemplate(output_path, pagesize=letter)
            styles = getSampleStyleSheet()
            elements = []

            # Custom Styles
            title_style = ParagraphStyle(
                'TitleStyle',
                parent=styles['Heading1'],
                fontSize=24,
                textColor=colors.HexColor("#2c3e50"),
                spaceAfter=20
            )
            
            # Header
            elements.append(Paragraph("AegisUSB Forensic Intelligence Report", title_style))
            elements.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
            elements.append(Paragraph(f"Total Devices Scanned: {len(devices)}", styles['Normal']))
            elements.append(Spacer(1, 20))

            for i, d in enumerate(devices, 1):
                # Device Header
                elements.append(Paragraph(f"Device #{i}: {d.friendly_name}", styles['Heading2']))
                
                # Risk Badge
                risk_color = colors.green
                if d.risk_level == "Critical": risk_color = colors.red
                elif d.risk_level == "High": risk_color = colors.orange
                elif d.risk_level == "Medium": risk_color = colors.yellow
                
                elements.append(Paragraph(f"<b>RISK LEVEL: {d.risk_level}</b>", 
                                        ParagraphStyle('Risk', parent=styles['Normal'], textColor=risk_color)))
                
                # Device Info Table
                data = [
                    ["Property", "Value"],
                    ["Serial Number", d.serial_number or "N/A"],
                    ["VID / PID", f"{d.vendor_id} / {d.product_id}"],
                    ["Manufacturer", d.vendor_name or "Unknown"],
                    ["Device Class", d.device_class or "Unknown"],
                    ["Drive Letter", d.drive_letter or "N/A"]
                ]
                t = Table(data, colWidths=[120, 300])
                t.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#ecf0f1")),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('GRID', (0, 0), (-1, -1), 1, colors.grey)
                ]))
                elements.append(t)
                elements.append(Spacer(1, 15))

                # Alerts
                alerts = []
                if d.anomaly_alerts: alerts.extend([f"Anomaly: {a}" for a in d.anomaly_alerts])
                if d.rule_matches: alerts.extend([f"Threat: {m.rule_name}" for m in d.rule_matches])
                if getattr(d, "network_alerts", None): alerts.extend([f"Network: {a['message']}" for a in d.network_alerts])
                
                if alerts:
                    elements.append(Paragraph("Security Alerts", styles['Heading3']))
                    for a in alerts:
                        elements.append(Paragraph(f"• {a}", styles['Normal']))
                    elements.append(Spacer(1, 10))

                elements.append(Spacer(1, 20))

            doc.build(elements)
            log.info(f"PDF Report successfully generated: {output_path}")
            return True
        except Exception as e:
            log.error(f"PDF creation failed: {e}")
            return False

    @staticmethod
    def send_to_siem(device: USBDevice):
        """
        Stub for SIEM integration (Syslog/UDP/HTTP).
        """
        log.debug(f"SIEM: Exporting device {device.serial_number} metadata...")
        # Implementation would use logging.handlers.SysLogHandler or a REST client
        pass
