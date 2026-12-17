"""
AegisUSB UI: Forensic Report Generation and Export.

Handles the generation of high-fidelity PDF reports and provides stubs for
exporting forensic metadata to external systems like SIEMs.
"""
import os
import logging
from datetime import datetime, timezone
from typing import List, Optional
from xml.sax.saxutils import escape as xml_escape
from ..core.device import USBDevice

log = logging.getLogger("scanner")


class ReportGenerator:
    """
    Service for generating formal forensic documentation.

    Orchestrates the creation of portable reports (PDF) and the integration
    with enterprise security monitoring infrastructures.
    """

    @staticmethod
    def generate_pdf(
        devices: List[USBDevice],
        output_path: str,
        case_id: Optional[str] = None,
        examiner: Optional[str] = None,
        collection_warnings: Optional[List[str]] = None,
    ):
        """Generate a high-fidelity PDF forensic report."""
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        except ImportError:
            log.error("ReportLab not found. PDF generation failed.")
            return False

        try:
            doc = SimpleDocTemplate(output_path, pagesize=letter)
            styles = getSampleStyleSheet()
            elements = []

            title_style = ParagraphStyle(
                "TitleStyle",
                parent=styles["Heading1"],
                fontSize=24,
                textColor=colors.HexColor("#2c3e50"),
                spaceAfter=20,
            )

            elements.append(Paragraph("AegisUSB Forensic Intelligence Report", title_style))
            elements.append(Paragraph(f"Case ID: {xml_escape(str(case_id or 'N/A'))} | Examiner: {xml_escape(str(examiner or 'N/A'))}", styles["Normal"]))
            elements.append(Paragraph(f"Generated on: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}", styles["Normal"]))
            elements.append(Paragraph(f"Total Devices Scanned: {len(devices)}", styles["Normal"]))
            elements.append(Spacer(1, 14))

            if collection_warnings:
                elements.append(Paragraph("Collection Warnings &amp; Limitations", styles["Heading3"]))
                for w in collection_warnings:
                    elements.append(Paragraph(f"• {xml_escape(str(w))}", styles["Normal"]))
                elements.append(Spacer(1, 12))

            for i, d in enumerate(devices, 1):
                elements.append(Paragraph(f"Device #{i}: {xml_escape(str(d.friendly_name or 'Unknown'))}", styles["Heading2"]))

                risk_level = d.risk_level or "Low"
                risk_color = colors.green
                if risk_level == "Critical":
                    risk_color = colors.red
                elif risk_level == "High":
                    risk_color = colors.orange
                elif risk_level == "Medium":
                    risk_color = colors.yellow

                elements.append(
                    Paragraph(
                        f"<b>RISK LEVEL: {xml_escape(str(risk_level))}</b>",
                        ParagraphStyle("Risk", parent=styles["Normal"], textColor=risk_color),
                    )
                )

                conf_score = (d.properties or {}).get("confidence_score")
                users_list = (d.properties or {}).get("users") or []
                data = [
                    ["Property", "Value"],
                    ["Serial Number", d.serial_number or "N/A"],
                    ["VID / PID", f"{d.vendor_id} / {d.product_id}"],
                    ["Manufacturer", d.vendor_name or "Unknown"],
                    ["Device Class", d.device_class or "Unknown"],
                    ["Size", d.size or "Unknown"],
                    ["Drive Letter", d.drive_letter or "N/A"],
                    ["Users", ", ".join(str(u) for u in users_list) if users_list else "N/A"],
                    ["Confidence Score", f"{conf_score}/100" if conf_score is not None else "N/A"],
                    ["Evidence SHA-256", d.evidence_hash or "N/A"],
                ]
                t = Table(data, colWidths=[120, 300])
                t.setStyle(
                    TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ecf0f1")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 10),
                        ("BOTTOMPADDING", (0, 0), (-1, 0), 12),
                        ("GRID", (0, 0), (-1, -1), 1, colors.grey),
                    ])
                )
                elements.append(t)
                elements.append(Spacer(1, 15))

                alerts = []
                if d.anomaly_alerts:
                    alerts.extend([f"Anomaly: {a}" for a in d.anomaly_alerts])
                if d.rule_matches:
                    alerts.extend([f"Threat: [{m.severity}] {m.rule_name}" for m in d.rule_matches])
                for a in (d.properties or {}).get("exfiltration_alerts", []):
                    alerts.append(f"Exfiltration: {a}")
                for a in (d.properties or {}).get("lnk_suspicious_targets", []):
                    alerts.append(f"LNK Payload: {a}")
                for a in (d.properties or {}).get("executed_from_usb", []):
                    alerts.append(f"USB Execution (Prefetch): {a}")
                for a in getattr(d, "network_alerts", None) or []:
                    alerts.append(f"Network: {a.get('message') or a.get('type', 'Network Alert')}")
                for a in getattr(d, "memory_alerts", None) or []:
                    alerts.append(f"Memory: {a.get('message') or a.get('type', 'Memory Alert')}")
                for a in (d.payload_alerts or []):
                    alerts.append(f"Payload: {a.get('name') or a.get('type', 'Payload Alert')}")

                if alerts:
                    elements.append(Paragraph("Security Alerts", styles["Heading3"]))
                    for a in alerts:
                        elements.append(Paragraph(f"• {xml_escape(str(a))}", styles["Normal"]))
                    elements.append(Spacer(1, 10))

                elements.append(Spacer(1, 20))

            doc.build(elements)
            log.info("PDF Report successfully generated: %s", output_path)
            return True
        except Exception as e:
            log.error("PDF creation failed: %s", e)
            return False

    @staticmethod
    def send_to_siem(device: USBDevice):
        """
        Export device telemetry to an HTTP SIEM webhook (SIEM_WEBHOOK_URL) or log.
        """
        webhook = os.getenv("SIEM_WEBHOOK_URL")
        payload = {
            "serial": device.serial_number,
            "vid": device.vendor_id,
            "pid": device.product_id,
            "friendly_name": device.friendly_name,
            "risk_level": device.risk_level,
            "rules": [m.rule_name for m in (device.rule_matches or [])],
            "anomalies": device.anomaly_alerts,
        }
        if webhook:
            try:
                import requests
                requests.post(webhook, json=payload, timeout=5)
            except Exception as e:
                log.warning("SIEM HTTP forward failed: %s", e)
        else:
            log.info("SIEM event (dry-run; set SIEM_WEBHOOK_URL to forward): %s", payload)
