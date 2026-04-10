"""
AegisUSB UI: Terminal and HTML Rendering.

Provides sophisticated UI components for displaying forensic scan results in
both high-fidelity ANSI terminal cards and styled HTML reports.
"""
import re
from datetime import datetime
from typing import List, Optional, Dict, Any, Tuple
from ..core.device import USBDevice

#  Professional UI palette (256-colour)
def _bg(n):  return f"\033[48;5;{n}m"
def _fg(n):  return f"\033[38;5;{n}m"
_R  = "\033[0m"
_B  = "\033[1m"
_DIM= "\033[2m"

# Structural
_C_BORDER = _fg(240)  # medium grey
_C_FGL    = _fg(252)  # near-white  — primary text
_C_LABEL  = _fg(244)  # grey        — key labels
_C_DIM    = _fg(238)  # very dim    — dots / decorative
_C_ACCENT = _fg(67)   # steel blue  — section headers
_C_HASH   = _fg(66)   # teal        — hashes
_C_TS     = _fg(241)  # dim grey    — timestamps

# Risk
_C_CRIT   = _fg(161)  # deep red-pink
_C_HIGH   = _fg(167)  # soft red
_C_MED    = _fg(172)  # amber
_C_LOW    = _fg(71)   # sage green
_C_INFO   = _fg(67)   # steel blue

# Alerts
_C_WARN   = _fg(172)  # amber
_C_DANGER = _fg(167)  # soft red
_C_RULE   = _fg(161)  # rule red

# Timeline
_C_FIRST  = _fg(71)   # green
_C_LAST   = _fg(136)  # gold

_RISK_THEME = {
    "Critical": (_C_CRIT, "CRITICAL", "●"),
    "High":     (_C_HIGH, "HIGH",     "●"),
    "Medium":   (_C_MED,  "MEDIUM",   "◐"),
    "Low":      (_C_LOW,  "LOW",      "○"),
}

_TYPE_ICON = {
    "storage":         ("▪", _C_ACCENT),
    "microcontroller": ("◈", _C_MED),
    "hid":             ("⌨", _C_LABEL),
    "hub":             ("⬡", _C_LABEL),
}

_SEVERITY_COLOUR = {
    "Critical": "\033[95m",   # magenta
    "High":     "\033[91m",   # red
    "Medium":   "\033[93m",   # yellow
    "Low":      "\033[94m",   # blue
    "Info":     "\033[92m",   # green
}

def _vis(s):
    return len(re.sub(r'\033\[[^m]*m', '', str(s)))

def _rp(s, n):
    return str(s) + ' ' * max(n - _vis(s), 0)

# Box helpers
def _top(label, W):
    d = W - _vis(label) - 4
    return f"{_C_BORDER}\u250c\u2500 {_R}{label}{_C_BORDER} {'\u2500'*max(d,1)}\u2510{_R}"

def _div(label, W):
    if not label: return f"{_C_BORDER}\u251c{'\u2500'*W}\u2524{_R}"
    d = W - _vis(label) - 6
    return f"{_C_BORDER}\u251c\u2500\u2500 {_R}{label}{_C_BORDER} {'\u2500'*max(d,1)}\u2524{_R}"

def _bot(W): return f"{_C_BORDER}\u2514{'\u2500'*W}\u2518{_R}"

def _row(content, W):
    inner = _rp(f"  {content}", W-1)
    return f"{_C_BORDER}\u2502{_R}{inner}{_C_BORDER}\u2502{_R}"

def _kv(key, value, W, lw=18, vcol=None):
    if vcol is None: vcol = _C_FGL
    raw_v = str(value); avail = W - lw - 5
    if len(raw_v) > avail: raw_v = raw_v[:avail-1]+'…'
    dots_n = W - lw - _vis(raw_v) - 5
    dots   = f"{_C_DIM}{'·'*max(dots_n,1)}{_R}"
    inner  = _rp(f"  {_C_LABEL}{key:<{lw}}{_R}{dots} {vcol}{raw_v}{_R}", W-1)
    return f"{_C_BORDER}\u2502{_R}{inner}{_C_BORDER}\u2502{_R}"

def _alr(icon, msg, col, W):
    avail = W - 6
    if _vis(msg) > avail: msg = str(msg)[:avail-1]+'…'
    inner = _rp(f"  {col}{icon}  {msg}{_R}", W-1)
    return f"{_C_BORDER}\u2502{_R}{inner}{_C_BORDER}\u2502{_R}"

class Renderer:
    """
    Forensic Presentation Layer.
    
    Responsible for transforming complex USBDevice data models into human-readable
    and actionable security dashboards for the terminal and web browsers.
    """

    @staticmethod
    def render_device(device: USBDevice, display_number: Optional[int] = None) -> str:
        """Render a USB device as a clean professional card."""
        W = 72
        rcol, rlabel, rdot = _RISK_THEME.get(device.risk_level or "Low",
                                               (_C_LOW, "LOW", "○"))
        tch, tcol = _TYPE_ICON.get((device.device_type or "").lower(), ("▫", _C_LABEL))
        out = []

        # Header
        title_raw = device.friendly_name or "Unknown Device"
        title_col = f"{_C_FGL}{_B}{title_raw}{_R}"
        out.append(_top(title_col, W))
        
        badge = f"{tcol}{_B}{tch} {device.device_type or 'Device'}{_R}   " \
                f"{_C_DIM}#{display_number:02d}{_R}" if display_number else \
                f"{tcol}{_B}{tch} {device.device_type or 'Device'}{_R}"
        out.append(_row(badge, W))
        out.append(_div('', W))

        # Identity
        out.append(_kv("Serial",        device.serial_number, W))
        out.append(_kv("VID · PID",
                       f"{(device.vendor_id or '').upper()}  ·  "
                       f"{(device.product_id or '').upper()}", W))
        out.append(_kv("Manufacturer",  device.vendor_name or "—", W))
        out.append(_kv("Product",       device.product_description or "—", W))
        out.append(_kv("Type",          device.device_type or "—", W))
        out.append(_kv("Size",          device.size or "—", W))
        if device.version:
            out.append(_kv("Firmware",  device.version, W))
        if device.drive_letter:
            out.append(_kv("Drive",     device.drive_letter, W))
        if device.device_fingerprint:
            fp = (f"{device.device_fingerprint[:16]}  ···  "
                  f"{device.device_fingerprint[-8:]}")
            out.append(_kv("Fingerprint", fp, W, vcol=_C_HASH))

        # Timeline
        tl = (device.properties or {}).get("timeline", [])
        if tl:
            out.append(_div(f"{_C_ACCENT}  Timeline  {_R}", W))
            for i, evt in enumerate(tl):
                ts = evt.get("timestamp", "?"); ev = evt.get("event", "?")
                ec = _C_FIRST if "FIRST" in ev else _C_LAST if "LAST" in ev else _C_FGL
                pfx = "┌─" if i == 0 and len(tl) > 1 else \
                      "└─" if i == len(tl)-1 else "├─"
                inner = _rp(
                    f"  {_C_DIM}{pfx}{_R}  {_C_TS}{ts}{_R}  "
                    f"{_C_DIM}│{_R}  {ec}{ev}{_R}", W-1)
                out.append(f"{_C_BORDER}│{_R}{inner}{_C_BORDER}│{_R}")
        elif device.first_connect or device.last_connect:
            out.append(_div(f"{_C_ACCENT}  Timeline  {_R}", W))
            if device.first_connect:
                out.append(_kv("First connect",
                    device.first_connect.strftime("%Y-%m-%d  %H:%M:%S"), W,
                    vcol=_C_FIRST))
            if device.last_connect:
                out.append(_kv("Last connect",
                    device.last_connect.strftime("%Y-%m-%d  %H:%M:%S"), W,
                    vcol=_C_LAST))

        # Confidence
        conf  = (device.properties or {}).get("confidence", {})
        score = (device.properties or {}).get("confidence_score", 0) or 0
        if conf:
            filled  = int(score/10); empty = 10-filled
            bc = _C_LOW if score >= 70 else _C_MED if score >= 40 else _fg(240)
            bar = f"{bc}{'█'*filled}{_fg(237)}{'▒'*empty}{_R}"
            pct = f"{bc}{score}/100{_R}"
            out.append(_div(f"{_C_ACCENT}  Confidence  {_R}", W))
            score_row = _rp(f"  {_C_LABEL}Score  {_R}{bar}  {pct}", W-1)
            out.append(f"{_C_BORDER}│{_R}{score_row}{_C_BORDER}│{_R}")
            if conf.get("size"):
                out.append(_kv("  Size source",     conf["size"],     W, vcol=_C_DIM))
            if conf.get("timeline"):
                out.append(_kv("  Timeline source", conf["timeline"], W, vcol=_C_DIM))

        # Alerts
        all_a = list(device.anomaly_alerts or []) + list(device.spoof_alerts or [])
        props  = device.properties or {}
        if all_a or props.get("badusb_alert") or props.get("exfiltration_alerts") \
                or device.network_exfil or device.process_alerts or device.payload_alerts:
            out.append(_div(f"{_C_WARN}  Alerts  {_R}", W))
            if props.get("badusb_alert"):
                out.append(_alr("⚡", props["badusb_alert"], _C_DANGER, W))
            for a in props.get("exfiltration_alerts", []):
                out.append(_alr("◉", a, _C_CRIT, W))
            for a in (device.anomaly_alerts or []):
                out.append(_alr("▲", a, _C_WARN, W))
            for s in (device.spoof_alerts or []):
                out.append(_alr("◉", s, _C_DANGER, W))
            for n in (device.network_exfil or []):
                out.append(_alr("◈", n, _C_CRIT, W))
            for p in (device.process_alerts or [])[:3]:
                c = _C_CRIT if p.get("high_risk") else _C_WARN
                out.append(_alr("⚙",
                    f"PID {p['pid']}  {p['name']}  +{p['started_s_after_connect']}s",
                    c, W))
            for p in (device.payload_alerts or [])[:3]:
                out.append(_alr("▰", f"{p['name']}: {p['reason'][0]}", _C_CRIT, W))

        # Threat rules
        if device.rule_matches:
            out.append(_div(f"{_C_RULE}  Threat Rules  {_R}", W))
            sc_map  = {"Critical":_C_CRIT,"High":_C_HIGH,
                       "Medium":_C_MED,"Low":_C_LOW,"Info":_C_INFO}
            ico_map = {"Critical":"⬛","High":"▰","Medium":"▱",
                       "Low":"▫","Info":"ℹ"}
            for m in device.rule_matches:
                sc  = sc_map.get(m.severity, _C_FGL)
                ico = ico_map.get(m.severity, "•")
                sev = f"{sc}[{m.severity}]{_R}"
                out.append(_alr(ico, f"{sev}  {_B}{m.rule_name}{_R}", sc, W))
                if m.description:
                    desc = m.description
                    if _vis(desc)>W-10: desc=desc[:W-11]+"…"
                    out.append(_row(f"     {_C_DIM}{desc}{_R}", W))
                if m.tags:
                    ts_s = f"  {_C_DIM}│{_R}  ".join(
                        f"{_C_ACCENT}{t}{_R}" for t in m.tags)
                    out.append(_row(f"     {_C_DIM}Tags  {_R}{ts_s}", W))

        # File forensics
        if device.file_forensics:
            sus = [f for f in device.file_forensics if f.get("suspicious")]
            out.append(_div(f"{_C_ACCENT}  File Forensics  {_R}", W))
            c = _C_CRIT if sus else _C_LOW
            out.append(_row(
                f"  Scanned  {_C_FGL}{len(device.file_forensics)}{_R} files  "
                f"·  Suspicious  {c}{len(sus)}{_R}", W))
            for f in sus[:5]:
                out.append(_alr("▲", f"{f['filename']}  ({f.get('size_human','?')})",
                                 _C_WARN, W))

        # Users
        users = (device.properties or {}).get("users", [])
        if users:
            out.append(_div(f"{_C_ACCENT}  Users  {_R}", W))
            out.append(_row(f"  {_C_FGL}{'  ·  '.join(users)}{_R}", W))
            fu = (device.properties or {}).get("first_user")
            if fu:
                out.append(_kv("  First seen", fu, W, vcol=_C_FIRST))

        # Evidence
        if device.evidence_hash:
            out.append(_div(f"{_C_ACCENT}  Evidence  {_R}", W))
            eh = f"{device.evidence_hash[:20]}  ···  {device.evidence_hash[-12:]}"
            out.append(_kv("SHA-256", eh, W, vcol=_C_HASH))
            if device.case_id:
                out.append(_kv("Case ID", device.case_id, W, vcol=_C_LAST))

        # Risk footer
        out.append(_div('', W))
        now_s   = datetime.now().strftime("%Y-%m-%d  %H:%M")
        rl_left = f"  {rcol}{_B}{rdot}  Risk Level  {rlabel}{_R}"
        ts_right= f"{_C_DIM}{now_s}  {_R}"
        pad_n   = W - _vis(rl_left) - _vis(ts_right)
        footer  = _rp(f"{rl_left}{' '*max(pad_n,2)}{ts_right}", W-1)
        out.append(f"{_C_BORDER}│{_R}{footer}{_C_BORDER}│{_R}")
        out.append(_bot(W))
        return "\n".join(out)
    @staticmethod
    def render_html(devices: List[USBDevice], case_id: str = "N/A") -> str:
        """Generate a professional styled HTML forensic report."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        html = [f"""
<!DOCTYPE html>
<html>
<head>
    <title>AegisUSB Forensic Report - {case_id}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f4f7f6; color: #333; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
        .meta {{ background: #ecf0f1; padding: 10px 20px; border-bottom: 2px solid #bdc3c7; font-size: 0.9em; }}
        .device-card {{ background: white; margin-top: 20px; padding: 20px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); border-left: 10px solid #7f8c8d; }}
        .device-card.High {{ border-left-color: #e67e22; }}
        .device-card.Critical {{ border-left-color: #e74c3c; }}
        .device-card.Medium {{ border-left-color: #f1c40f; }}
        .device-card.Low {{ border-left-color: #27ae60; }}
        h2 {{ margin-top: 0; color: #2c3e50; }}
        .label {{ font-weight: bold; color: #7f8c8d; width: 150px; display: inline-block; }}
        .alert {{ color: #c0392b; background: #fdf2f2; padding: 5px 10px; border-radius: 4px; margin: 5px 0; font-size: 0.9em; }}
        .tag {{ background: #3498db; color: white; padding: 2px 8px; border-radius: 12px; font-size: 0.8em; margin-right: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #eee; }}
        th {{ color: #7f8c8d; font-size: 0.8em; text-transform: uppercase; }}
        .footer {{ margin-top: 40px; text-align: center; color: #bdc3c7; font-size: 0.8em; }}
    </style>
</head>
<body>
    <div class="header"><h1>AegisUSB Forensic Scan Report</h1></div>
    <div class="meta">Case ID: <strong>{case_id}</strong> | Generated: {now} | Devices: {len(devices)}</div>
        """]

        for d in devices:
            risk = d.risk_level or "Low"
            html.append(f"""
    <div class="device-card {risk}">
        <h2>{d.friendly_name or 'Unknown Device'} <span style="float:right; font-size: 0.6em; color: #bdc3c7;">{risk.upper()} RISK</span></h2>
        <p><span class="label">Serial:</span> {d.serial_number}</p>
        <p><span class="label">VID / PID:</span> {d.vendor_id} / {d.product_id}</p>
        <p><span class="label">Manufacturer:</span> {d.vendor_name or 'N/A'}</p>
        <p><span class="label">Device Class:</span> {d.device_class or 'N/A'}</p>
""")
            if d.anomaly_alerts or d.rule_matches:
                html.append("<h3>Security Alerts</h3>")
                for a in d.anomaly_alerts:
                    html.append(f'<div class="alert">⚠️ {a}</div>')
                for m in d.rule_matches:
                    tags = " ".join([f'<span class="tag">{t}</span>' for t in (m.tags or [])])
                    html.append(f'<div class="alert">🛑 <strong>[{m.severity}] {m.rule_name}</strong> - {m.description} {tags}</div>')

            if d.file_forensics:
                html.append("<h3>File Forensics</h3><table><tr><th>File</th><th>Size</th><th>SHA-256</th></tr>")
                for f in d.file_forensics[:10]:
                    col = 'style="color:red; font-weight:bold;"' if f.get("suspicious") else ""
                    html.append(f'<tr {col}><td>{f["filename"]}</td><td>{f.get("size_human","?") }</td><td><code>{f.get("sha256","")[:16]}...</code></td></tr>')
                html.append("</table>")
            
            html.append("</div>")

        html.append(f'<div class="footer">Generated by AegisUSB Professional Scanner v2.0</div></body></html>')
        return "\n".join(html)
