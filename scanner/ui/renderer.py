"""
AegisUSB UI: Terminal and HTML Rendering.

Provides sophisticated UI components for displaying forensic scan results in
both high-fidelity ANSI terminal cards and styled HTML reports.
"""
import html as html_lib
import re
from datetime import datetime, timezone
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

# Box helpers (total line width = W + 2)
def _top(label, W):
    d = W - _vis(label) - 3
    return f"{_C_BORDER}\u250c\u2500 {_R}{label}{_C_BORDER} {'\u2500'*max(d,1)}\u2510{_R}"

def _div(label, W):
    if not label: return f"{_C_BORDER}\u251c{'\u2500'*W}\u2524{_R}"
    d = W - _vis(label) - 4
    return f"{_C_BORDER}\u251c\u2500\u2500 {_R}{label}{_C_BORDER} {'\u2500'*max(d,1)}\u2524{_R}"

def _bot(W): return f"{_C_BORDER}\u2514{'\u2500'*W}\u2518{_R}"

def _row(content, W):
    inner = _rp(f"  {content}", W)
    return f"{_C_BORDER}\u2502{_R}{inner}{_C_BORDER}\u2502{_R}"

def _kv(key, value, W, lw=18, vcol=None):
    if vcol is None: vcol = _C_FGL
    raw_v = str(value); avail = W - lw - 4
    if len(raw_v) > avail: raw_v = raw_v[:avail-1]+'…'
    dots_n = W - lw - _vis(raw_v) - 4
    dots   = f"{_C_DIM}{'·'*max(dots_n,1)}{_R}"
    inner  = _rp(f"  {_C_LABEL}{key:<{lw}}{_R}{dots} {vcol}{raw_v}{_R}", W)
    return f"{_C_BORDER}\u2502{_R}{inner}{_C_BORDER}\u2502{_R}"

def _alr(icon, msg, col, W):
    avail = W - 5
    if _vis(msg) > avail: msg = str(msg)[:avail-1]+'…'
    inner = _rp(f"  {col}{icon}  {msg}{_R}", W)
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
            display_tl = tl if len(tl) <= 8 else ([tl[0]] + tl[-7:])
            out.append(_div(f"{_C_ACCENT}  Timeline  {_R}", W))
            for i, evt in enumerate(display_tl):
                ts = str(evt.get("timestamp", "?"))
                ev = str(evt.get("event", "?"))
                ec = _C_FIRST if "FIRST" in ev else _C_LAST if "LAST" in ev else _C_FGL
                pfx = "┌─" if i == 0 and len(display_tl) > 1 else \
                      "└─" if i == len(display_tl)-1 else "├─"
                max_ev = max(10, W - len(ts) - 12)
                if len(ev) > max_ev:
                    ev = ev[:max_ev - 1] + "…"
                inner = _rp(
                    f"  {_C_DIM}{pfx}{_R}  {_C_TS}{ts}{_R}  "
                    f"{_C_DIM}│{_R}  {ec}{ev}{_R}", W)
                out.append(f"{_C_BORDER}│{_R}{inner}{_C_BORDER}│{_R}")
        elif device.first_connect or device.last_connect:
            out.append(_div(f"{_C_ACCENT}  Timeline  {_R}", W))
            if device.first_connect:
                fc = device.first_connect.astimezone() if device.first_connect.tzinfo else device.first_connect
                out.append(_kv("First connect",
                    fc.strftime("%Y-%m-%d  %H:%M:%S"), W,
                    vcol=_C_FIRST))
            if device.last_connect:
                lc = device.last_connect.astimezone() if device.last_connect.tzinfo else device.last_connect
                out.append(_kv("Last connect",
                    lc.strftime("%Y-%m-%d  %H:%M:%S"), W,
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
            score_row = _rp(f"  {_C_LABEL}Score  {_R}{bar}  {pct}", W)
            out.append(f"{_C_BORDER}│{_R}{score_row}{_C_BORDER}│{_R}")
            if conf.get("size"):
                out.append(_kv("  Size source",     conf["size"],     W, vcol=_C_DIM))
            if conf.get("timeline"):
                out.append(_kv("  Timeline source", conf["timeline"], W, vcol=_C_DIM))

        # Alerts
        all_a = list(device.anomaly_alerts or []) + list(device.spoof_alerts or [])
        mem_alerts = getattr(device, "memory_alerts", None) or []
        net_alerts = getattr(device, "network_alerts", None) or []
        props  = device.properties or {}
        if all_a or props.get("badusb_alert") or props.get("exfiltration_alerts") \
                or props.get("lnk_suspicious_targets") \
                or device.network_exfil or device.process_alerts or device.payload_alerts \
                or mem_alerts or net_alerts:
            out.append(_div(f"{_C_WARN}  Alerts  {_R}", W))
            if props.get("badusb_alert"):
                out.append(_alr("⚡", props["badusb_alert"], _C_DANGER, W))
            for a in props.get("exfiltration_alerts", []):
                out.append(_alr("◉", a, _C_CRIT, W))
            for a in props.get("lnk_suspicious_targets", []):
                out.append(_alr("▲", f"LNK Payload: {a}", _C_CRIT, W))
            for a in (device.anomaly_alerts or []):
                out.append(_alr("▲", a, _C_WARN, W))
            for s in (device.spoof_alerts or []):
                out.append(_alr("◉", s, _C_DANGER, W))
            for n in (device.network_exfil or []):
                out.append(_alr("◈", n, _C_CRIT, W))
            for n in net_alerts[:3]:
                msg = n.get("message") or n.get("type", "Network Alert")
                out.append(_alr("◈", msg, _C_CRIT, W))
            for m in mem_alerts[:3]:
                msg = m.get("message") or m.get("type", "Memory Anomaly")
                out.append(_alr("❖", msg, _C_CRIT, W))
            for p in (device.process_alerts or [])[:3]:
                c = _C_CRIT if p.get("high_risk") else _C_WARN
                out.append(_alr("⚙",
                    f"PID {p['pid']}  {p['name']}  +{p['started_s_after_connect']}s",
                    c, W))
            for p in (device.payload_alerts or [])[:3]:
                reasons = p.get("reason") or ["Suspicious payload"]
                name = p.get("name") or p.get("type", "Payload")
                out.append(_alr("▰", f"{name}: {reasons[0]}", _C_CRIT, W))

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

        # Recent USB file references & USB-executed binaries
        recent_files = (device.properties or {}).get("recent_files", [])
        executed_bins = (device.properties or {}).get("executed_from_usb", [])
        if recent_files or executed_bins:
            out.append(_div(f"{_C_ACCENT}  Recent Access  {_R}", W))
            for rf in recent_files[:5]:
                out.append(_alr("▪", rf, _C_FGL, W))
            for eb in executed_bins[:5]:
                out.append(_alr("▶", f"Prefetch: {eb}", _C_WARN, W))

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
        footer  = _rp(f"{rl_left}{' '*max(pad_n,2)}{ts_right}", W)
        out.append(f"{_C_BORDER}│{_R}{footer}{_C_BORDER}│{_R}")
        out.append(_bot(W))
        return "\n".join(out)
    @staticmethod
    def render_html(
        devices: List[USBDevice],
        case_id: str = "N/A",
        examiner: Optional[str] = None,
        collection_warnings: Optional[List[str]] = None,
    ) -> str:
        """Generate a professional styled HTML forensic report."""
        esc = html_lib.escape
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        safe_case_id = esc(str(case_id))
        safe_examiner = esc(str(examiner or "N/A"))
        html = [f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>AegisUSB Forensic Report - {safe_case_id}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f4f7f6; color: #333; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
        .meta {{ background: #ecf0f1; padding: 10px 20px; border-bottom: 2px solid #bdc3c7; font-size: 0.9em; }}
        .warn-box {{ background: #fff8e1; border-left: 6px solid #f39c12; padding: 12px 16px; margin-top: 16px; border-radius: 4px; }}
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
    <div class="meta">Case ID: <strong>{safe_case_id}</strong> | Examiner: <strong>{safe_examiner}</strong> | Generated: {esc(now_utc)} | Devices: {len(devices)}</div>
        """]

        if collection_warnings:
            html.append('<div class="warn-box"><strong>Collection Warnings &amp; Limitations:</strong><ul>')
            for w in collection_warnings:
                html.append(f"<li>{esc(str(w))}</li>")
            html.append("</ul></div>")

        for d in devices:
            risk = d.risk_level if d.risk_level in ("Critical", "High", "Medium", "Low") else "Low"
            mem_alerts = getattr(d, "memory_alerts", None) or []
            net_alerts = getattr(d, "network_alerts", None) or []
            ev_hash_row = (
                f'<p><span class="label">Evidence SHA-256:</span> <code>{esc(str(d.evidence_hash))}</code></p>'
                if d.evidence_hash else ""
            )
            conf_score = (d.properties or {}).get("confidence_score")
            conf_row = (
                f'<p><span class="label">Confidence:</span> {esc(str(conf_score))}/100</p>'
                if conf_score is not None else ""
            )
            users_list = (d.properties or {}).get("users") or []
            users_row = (
                f'<p><span class="label">Users:</span> {esc(", ".join(str(u) for u in users_list))}</p>'
                if users_list else ""
            )
            html.append(f"""
    <div class="device-card {esc(risk)}">
        <h2>{esc(d.friendly_name or 'Unknown Device')} <span style="float:right; font-size: 0.6em; color: #bdc3c7;">{esc(risk.upper())} RISK</span></h2>
        <p><span class="label">Serial:</span> {esc(str(d.serial_number))}</p>
        <p><span class="label">VID / PID:</span> {esc(str(d.vendor_id))} / {esc(str(d.product_id))}</p>
        <p><span class="label">Manufacturer:</span> {esc(d.vendor_name or 'N/A')}</p>
        <p><span class="label">Device Class:</span> {esc(d.device_class or 'N/A')}</p>
        <p><span class="label">Size:</span> {esc(d.size or 'Unknown')}</p>
        {users_row}
        {conf_row}
        {ev_hash_row}
""")
            tl = (d.properties or {}).get("timeline") or []
            if tl:
                html.append("<h3>Forensic Timeline</h3><table><tr><th>Timestamp</th><th>Event</th><th>Source</th></tr>")
                for evt in tl[:20]:
                    html.append(
                        f'<tr><td>{esc(str(evt.get("timestamp_utc") or evt.get("timestamp", "?")))}</td>'
                        f'<td>{esc(str(evt.get("event", "?")))}</td>'
                        f'<td>{esc(str(evt.get("source", "")))}</td></tr>'
                    )
                html.append("</table>")
            if d.anomaly_alerts or d.rule_matches or mem_alerts or net_alerts or d.payload_alerts \
                    or (d.properties or {}).get("exfiltration_alerts") \
                    or (d.properties or {}).get("lnk_suspicious_targets"):
                html.append("<h3>Security Alerts</h3>")
                for a in (d.properties or {}).get("exfiltration_alerts", []):
                    html.append(f'<div class="alert">📤 {esc(str(a))}</div>')
                for a in (d.properties or {}).get("lnk_suspicious_targets", []):
                    html.append(f'<div class="alert">🔗 LNK Payload: {esc(str(a))}</div>')
                for a in d.anomaly_alerts:
                    html.append(f'<div class="alert">⚠️ {esc(str(a))}</div>')
                for m in d.rule_matches:
                    tags = " ".join([f'<span class="tag">{esc(str(t))}</span>' for t in (m.tags or [])])
                    html.append(
                        f'<div class="alert">🛑 <strong>[{esc(str(m.severity))}] {esc(str(m.rule_name))}</strong>'
                        f' - {esc(str(m.description))} {tags}</div>'
                    )
                for ma in mem_alerts:
                    html.append(f'<div class="alert">🧬 {esc(str(ma.get("message") or ma.get("type", "Memory Anomaly")))}</div>')
                for na in net_alerts:
                    html.append(f'<div class="alert">📡 {esc(str(na.get("message") or na.get("type", "Network Alert")))}</div>')
                for pa in (d.payload_alerts or []):
                    reasons = ", ".join(str(r) for r in (pa.get("reason") or []))
                    html.append(f'<div class="alert">🦠 {esc(str(pa.get("name") or pa.get("type", "Payload")))}: {esc(reasons)}</div>')

            if d.file_forensics:
                html.append("<h3>File Forensics</h3><table><tr><th>File</th><th>Size</th><th>SHA-256</th></tr>")
                for f in d.file_forensics[:10]:
                    col = 'style="color:red; font-weight:bold;"' if f.get("suspicious") else ""
                    html.append(
                        f'<tr {col}><td>{esc(str(f["filename"]))}</td>'
                        f'<td>{esc(str(f.get("size_human", "?")))}</td>'
                        f'<td><code>{esc(str(f.get("sha256", ""))[:16])}...</code></td></tr>'
                    )
                html.append("</table>")

            html.append("</div>")

        html.append('<div class="footer">Generated by AegisUSB Professional Scanner v2.0</div></body></html>')
        return "\n".join(html)
