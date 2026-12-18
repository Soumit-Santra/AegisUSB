# 🛡️ AegisUSB — Advanced USB Forensic Analysis & Threat Detection Tool

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green)
![Privileges](https://img.shields.io/badge/Requires-Admin%20%2F%20Root-orange)
![Security](https://img.shields.io/badge/Purpose-Authorized%20Forensics%20Only-red)
![License](https://img.shields.io/badge/License-MIT-yellow)

**Created by Soumit Santra — AegisUSB: Professional USB Forensic Analysis**
© 2026 Soumit Santra. All rights reserved.

---

## ⚠️ CRITICAL LEGAL & ETHICAL NOTICE

> **THIS TOOL IS STRICTLY FOR AUTHORIZED FORENSIC INVESTIGATIONS ONLY!**
>
> - **DO NOT USE** on systems or devices you don't own or without explicit written permission
> - **UNAUTHORIZED DEVICE SCANNING** is illegal under the Computer Fraud and Abuse Act (USA), Computer Misuse Act (UK), and similar laws worldwide
> - **OBTAIN WRITTEN AUTHORIZATION** before scanning any third-party systems or devices
> - **THE AUTHOR IS NOT RESPONSIBLE** for misuse, damages, legal consequences, or illegal activities
> - **VIOLATORS FACE CRIMINAL PROSECUTION** including fines and imprisonment

**Ethical Use Only:**
- Authorized digital forensics with written permission
- Incident response on systems you own or are contracted to protect
- Security auditing of your own infrastructure
- Educational learning in controlled lab environments
- Professional penetration testing with proper contracts
- Corporate USB policy enforcement with employee consent
- **Never use against devices or systems without explicit written permission**

---

## 📚 Educational Purpose

This tool is designed to help security professionals, incident responders, and system administrators understand:

- USB-based attack vectors and BadUSB techniques
- Hardware-level threat detection and forensic methodology
- Malware payload identification and quarantine workflows
- Behavioral anomaly detection against a persistent baseline
- File forensics, SHA-256 evidence hashing, and chain of custody
- MITRE ATT&CK technique mapping for threat rule development

---

## ✨ Features

### 🖥️ Device Discovery & Identification

- **Windows Registry & Property Timestamps** — Scans USBSTOR, USB, and HID branches (with `LastWrite` FILETIME and `Properties\{83da6326-...}` `0064`/`0066`/`0067` first-install/arrival/removal timestamps when permitted)
- **SetupAPI & Event Log Correlation** — Parses `C:\Windows\INF\setupapi.dev*.log`, `DriverFrameworks-UserMode/Operational` (`2003–2010`, `2100–2102`), `Partition/Diagnostic` (`1006` for offline disk capacity & MBR/GPT layout), and `Security` (`6416` user recognition, `4663` write telemetry) into a multi-source timeline & confidence score
- **User Attribution & Post-Removal Proof** — Maps `HKU\<SID>\...\MountPoints2` and `Portable Devices` to user accounts (`properties.users`), parses binary `[MS-SHLLINK]` `.lnk` files (`VolumeSerialNumber`, `DRIVE_REMOVABLE`, `TrackerDataBlock`) and `AutomaticDestinations` Jump Lists, inspects Windows Prefetch (`*.pf` including Win10/11 MAM decompression), and detects NTFS `$UsnJrnl` write-burst exfiltration
- **Service-Aware Device Classification** — Distinguishes `HID Device`, `USB Hub`, `USB Composite`, `Mass Storage`, and programmable `Microcontroller` VIDs (`239a`, `2e8a`, `2341`, `1b4f`, `16c0`, `303a`, `1a86`, `04d9`, `10c4`, `0403`, `03eb`)
- **Compound BadUSB Correlation** — Links `HID` and `Mass Storage` interfaces sharing the same hardware `ContainerID`
- **WMI / PowerShell Integration** — Live disk detection via `Win32_DiskDrive` → `Win32_DiskPartition` → `Win32_LogicalDisk` (resolving multi-partition drive letters and `Bootable` partition flags)
- **Linux Discovery, Mounts, & Kernel History** — Enumerates live `/sys/bus/usb/devices` (including `bInterfaceClass` classification and compound HID+Storage BadUSB detection), resolves mounted USB filesystems via `lsblk` + `/sys/block` + `/proc/mounts`, reconstructs historical plug/removal timelines from `journalctl` / `/var/log/kern.log` / `/var/log/syslog`, and correlates `~/.local/share/recently-used.xbel` file access
- **macOS Discovery & Unified Logs (`MacOSDiscovery`)** — Enumerates `system_profiler SPUSBDataType -json`, resolves `/Volumes/*` mount points and `diskutil info -plist` metadata, and parses `log show --predicate 'subsystem == "com.apple.usb"'` historical timelines
- **Official USB ID Database** — Resolves VID/PID via [usb.ids](http://www.linux-usb.org/usb.ids) with offline fallback, INF resource stripping, and 30+ common vendor hardcodes
- **USB Enrichment & Recent LNK Attribution** — `_enrich_usb_info()` back-fills VID/PID/vendor data via `ParentIdPrefix`, `_add_mount_info()` maps `MountedDevices`, and `_scan_recent_lnk_artifacts()` correlates Windows `Recent\*.lnk` files referencing USB drive letters
- **Multi-source Deduplication** — `_merge_devices()` normalizes PnP instance IDs without truncating port paths and merges registry + WMI metadata

### 🧠 Behavioral Baseline Engine

- **New Hardware Detection** — Case-insensitive serial matching flags devices never seen on this machine
- **New Vendor Detection** — Secondary alert when an entirely new brand appears alongside a new serial
- **Off-Hours Analysis** — Detects connections outside working hours (06:00–22:00 local time)
- **Multi-Host Persistence** — JSON baseline (`~/.scanner_baseline.json`) merges cleanly per `platform.node()` without overwriting other hosts
- **Known-Users Tracking** — `_known_users` set persisted and available for correlation rules
- **System Whitelist** — Suppresses alerts for Microsoft, Intel, Realtek, Standard USB Host Controllers, and similar system noise

### 🦠 Payload Detection

- **Magic Byte & Bilingual String Analysis** — PE/ELF headers, ZIP/JAR archives, shell shebangs, AutoRun markers, and suspicious strings (`IEX`, `DownloadString`, `EncodedCommand`, `mimikatz`, `WScript.Shell`, `netcat`, `mshta`, `certutil`) matched in both **ASCII** and **UTF-16LE**
- **Weaponized `.lnk` & Archive Inspection** — Inspects `.lnk` shortcut target commands and `.zip`/`.jar` archive entries without extracting files to disk
- **Suspicious Extensions & AutoRun** — `.exe`, `.dll`, `.ps1`, `.bat`, `.vbs`, `.lnk`, `autorun.inf`, and 10+ additional types across all resolved drive letters
- **Serial/IoT Port Inspection** — Hidden serial interface detection via `pyserial` for storage, microcontroller, and composite devices

### 🔬 File Forensics

- **SHA-256 Evidence Hashing** — Cryptographic integrity for every scanned file; files over 512 MB use a 4 MB partial hash to prevent DoS
- **Shannon Entropy & Obfuscation** — Detects encrypted/packed payloads (entropy > 7.5) and ASCII/UTF-16LE obfuscation markers
- **Double-Extension & Hidden Files** — Catches disguised names like `document.exe.pdf`, `.`-prefixed files, and Windows hidden file attributes
- **NTFS `Zone.Identifier` ADS** — Reads Mark-of-the-Web Alternate Data Streams on Windows when present
- **YARA Rule Scanning** — Custom signature-based malware detection; gracefully disabled if rules fail to load
- **VirusTotal Hash Lookup** — Optional cloud reputation check on every file's SHA-256 via the intel service
- **PE, Macro, & ISO Deep Inspection** — Inspects PE binaries (compile timestamp, `imphash`, suspicious imports, Windows Authenticode `WinVerifyTrust` verification), Office VBA macros (`.docm`/`.xlsm`), and `.iso`/`.img` payloads (`deep_inspect.py`)
- **Offline Evidence Mode (`--offline`)** — Analyzes acquired triage directories (`setupapi.dev*.log`, `SYSTEM`/`SOFTWARE`/`NTUSER.DAT` hives via `regipy`, `.evtx` via `python-evtx`, `Recent` `.lnk`/Jump Lists, and raw/`.E01` disk images via `pytsk3`) without touching a live suspect OS or requiring admin privileges
- **Protected Quarantine** — Archives quarantined malware into AES-256 encrypted `.zip` containers (password `infected` via `pyzipper`) or inert `.quar` copies with `.meta.json` sidecars inside `--case-dir`
- **Path Traversal Protection** — `os.path.commonpath()` guard blocks directory escape attacks before every file inspection
- **Concurrent Scanning** — `ThreadPoolExecutor` with 4 workers and a 30-second timeout for high-throughput device scanning

### ⚙️ Live Process Correlation & Keystroke-Burst Monitor

- **60-Second Correlation Window** — Catches processes spawned right after USB insertion (with boot-time noise suppression within 90s of OS boot unless tied directly to USB files)
- **High-Risk Process & USB Executable Tracking** — `powershell`, `cmd`, `wscript`, `mshta`, `certutil`, `netcat`, `python`, `curl`, `wget`, and executables launched directly from or opening files on USB drive letters
- **Privacy-Safe HID Keystroke-Burst Detector** — In `--monitor` mode (Windows Win32 hook or Linux optional `evdev`), tracks **only** inter-keystroke timing intervals (never key codes or typed text) to alert on synthetic BadUSB injection bursts (median interval `≤ 25 ms` / `≥ 40 keys/s`)

### 🧬 Memory Forensics

- **Reflective Injection Detection** — Uses `VirtualQueryEx` on Windows (`MEM_PRIVATE` + executable protection) and `psutil.memory_maps()` to detect unbacked executable memory regions
- **Sensitive Module Load Detection** — Flags executable code loaded from high-risk paths: `\Temp\`, `\AppData\`, `\Users\Public\`, `\Downloads\`
- **Staged Pipeline Execution** — Runs strictly after `ProcessCorrelator` in Stage 2 of `ScanPipeline`

### 📡 Network Intelligence

- **VID:PID to Interface Mapping** — Uses PowerShell `Win32_NetworkAdapter` CIM queries on Windows, `/sys/class/net/*/device` sysfs traversal on Linux, and `networksetup -listallhardwareports` on macOS to match hardware to OS interface names
- **Bounded Packet Capture** — Scapy-based bounded PCAP on the matched interface (optional dependency)
- **Malicious IP & DNS Tunnel Detection** — Cached AbuseIPDB reputation checks on public source/destination IPs and high-length subdomain heuristics

### 🛡️ Threat Rule Engine

- **13 Built-in MITRE ATT&CK Rules** — Covering exfiltration, BadUSB/Rubber Ducky/Pico/Teensy/Arduino, compound `ContainerID` HID+Storage devices, bootkits, unknown vendors, microcontrollers, and C2 adapters
- **Custom JSON Rules** — Load your own rules from any directory with `--rules`
- **Rich Condition Operators** — `equals`, `contains`, `exists`, `not_exists`, `matches` (regex), `length_gt`, `is_true`, `is_false`, `gt`, `gte`, `lt`, `lte`
- **Nested Field Paths** — Conditions can address nested dict fields like `properties.users` or `properties.badusb_alert`
- **Rule Override / Promotion** — Evaluates after all analysis engines and promotes heuristic risk upward when higher-severity rules fire

### 📊 Risk Scoring

- **Two-Stage Scoring** — Weighted heuristic factors (bootable `+15`, new hardware `+20`, suspicious files `+40`, compound BadUSB `+50`, network `+50`, memory `+60`, etc.) followed by rule engine override
- **Risk Levels** — Low / Medium / High / Critical with explicit score thresholds (`20` / `40` / `70`)

### 🗄️ Evidence Database

- **SQLite Case Management** — Persistent evidence database (`.aegisusb_case.db`) with clean connection closing and UTC timestamps
- **Deduplicated SHA-256 Artifacts** — `forensic_artifacts` table indexed on `sha256` with unique `(device_serial, path, sha256)` constraint
- **Upsert Logic** — Re-scanning the same device updates `last_seen` and `risk_score` without duplicating rows

### 📋 Reporting & Output

- **Professional Terminal UI** — Uniform-width 256-colour device cards with risk badges, local-time timeline, alerts, recent USB `.lnk` access, rule matches with MITRE tags, and file forensics summaries
- **HTML & PDF Forensic Reports** — XSS/XML-escaped styled HTML dashboard and ReportLab PDF report
- **JSON & Plain Text Logs** — Machine-readable dataclass JSON and plain-text logs
- **SIEM Webhook Integration** — `send_to_siem()` supports HTTP forwarding when `SIEM_WEBHOOK_URL` is configured
- **Real-time Monitoring Mode** — WMI `Win32_USBControllerDevice` watcher on Windows and `pyudev` netlink monitor (with 2s diff-polling fallback) on Linux, paired with the privacy-safe keystroke-burst detector

### 🔗 External Intelligence

- **AbuseIPDB Integration** — IP reputation checks with configurable confidence threshold (>50)
- **VirusTotal Integration** — File hash reputation checks; reports detection count out of total engine count
- **API Key via Environment Variables** — `ABUSEIPDB_KEY` and `VIRUSTOTAL_KEY` — no hardcoded credentials

---

## 🛠️ Requirements

- Python **3.8+**
- **Windows**: Administrator privileges required (Registry + WMI access)
- **Linux**: Root privileges required (`/sys/bus/usb` access)

**Install all dependencies (Recommended):**
```bash
pip install -r requirements.txt
```

**Core dependencies included:**
- `psutil` — System and process monitoring
- `python-dotenv` — Environment variable management
- `wmi` — Windows hardware event monitoring
- `pywin32` — Windows system integration

**Optional (enhanced capabilities):**
- `yara-python` — YARA rule-based file scanning
- `pyserial` — Serial/IoT port detection
- `scapy` — Live packet capture for USB network adapters
- `reportlab` — PDF forensic report generation
- `requests` — AbuseIPDB / VirusTotal intel lookups

---

## 💻 Installation

### Option 1: Clone from GitHub (Recommended)

```bash
git clone https://github.com/Soumit-Santra/AegisUSB.git
cd AegisUSB

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate       # Linux/macOS
venv\Scripts\activate          # Windows

# Install dependencies
pip install -r requirements.txt
```

### Option 2: Direct Download

1. Download the repository as a ZIP from GitHub
2. Extract and navigate into the folder
3. Run `pip install -r requirements.txt`
4. Launch with `python -m scanner.main`

---

## 🚦 Usage

### Basic Scan

> [!NOTE]
> **Windows Users:** AegisUSB includes **Automatic UAC Elevation**. If run from a standard terminal, it will attempt to relaunch itself as Administrator. However, for the best experience, manually launch your terminal as Administrator.

```bash
# Windows (from project root or inside scanner/)
python -m scanner.main
python scanner/main.py

# Linux / macOS
sudo python -m scanner.main
```

### Command-Line Options

```
usage: main.py [-h] [-v] [-j] [-m] [-r RULES] [-y YARA]

options:
  -h, --help            Show this help message and exit
  -v, --verbose         Enable debug logging
  -j, --json            Output raw JSON (suitable for piping to SIEM/jq)
  -m, --monitor         Real-time device monitoring mode (Ctrl+C to exit)
  -r RULES, --rules     Path to a directory of custom JSON threat rules
  -y YARA, --yara       Path to a compiled YARA rules file
  --case-dir CASE_DIR   Isolated examiner directory for DB, quarantine, and manifest
  --case-id CASE_ID     Explicit forensic Case ID (auto-generated UTC ID if omitted)
  --examiner EXAMINER   Examiner name recorded in Chain-of-Custody metadata
  --read-only-check     Warn if mounted target USB volumes are writable
  --offline EVIDENCE_DIR Analyze offline hives, EVTX, SetupAPI logs, and disk images
```

### Example Workflows

**Standard forensic scan with terminal UI:**
```bash
sudo python -m scanner.main
```

**JSON output — pipe into jq or a SIEM:**
```bash
sudo python -m scanner.main --json | jq .
```

**Real-time USB monitoring:**
```bash
sudo python -m scanner.main --monitor
```

**Load custom threat rules + YARA signatures:**
```bash
sudo python -m scanner.main --rules ./my_rules/ --yara ./signatures.yar
```

**Enable external intel & SIEM forwarding (Optional):**

> [!NOTE]
> Creating a `.env` file is **100% optional**. All local and offline forensic features (hardware discovery, BadUSB detection, Registry/SetupAPI/EVTX/LNK/Prefetch/USN parsing, file/YARA/PE/macro/ISO scanning, quarantine, manifests, and reports) work offline without `.env`.

Only configure `.env` if you want optional cloud/SIEM integrations (`ABUSEIPDB_KEY`, `VIRUSTOTAL_KEY`, or `SIEM_WEBHOOK_URL`):

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env  # Linux/macOS
   copy .env.example .env # Windows
   ```
2. Open `.env` and fill in only the keys you need (`.env` is gitignored so your keys stay local):
   - `VIRUSTOTAL_KEY` — checks scanned file SHA-256 hashes against VirusTotal
   - `ABUSEIPDB_KEY` — checks public IPs captured on USB network adapters against AbuseIPDB
   - `SIEM_WEBHOOK_URL` — forwards device metadata over HTTP via Export Wizard option 5
3. Run the scanner normally:
   ```bash
   python -m scanner.main
   ```

*Alternatively, use temporary environment variables:*
```bash
# Windows (PowerShell)
$env:ABUSEIPDB_KEY="your_key_here"; python -m scanner.main

# Linux / macOS
export ABUSEIPDB_KEY="your_key_here"
sudo -E python -m scanner.main
```

**Verbose debug output:**
```bash
sudo python -m scanner.main --verbose
```

---

## 📁 Project Structure

```
scanner/
├── core/
│   ├── device.py          # USBDevice dataclass — central data model
│   ├── risk.py            # Two-stage weighted risk scoring engine
│   ├── fingerprint.py     # SHA-256 identity and device fingerprint hashing
│   ├── pipeline.py        # Async engine orchestration pipeline
│   ├── registry.py        # Engine dependency injection registry
│   ├── intel.py           # AbuseIPDB + VirusTotal external intel service
│   ├── case_manager.py    # SQLite evidence and case database
│   └── custody.py         # Chain-of-Custody manifest, SHA-256 & read-only checks
├── engines/
│   ├── baseline.py        # Behavioral anomaly detection + Windows/Linux discovery
│   ├── deep_inspect.py    # PE/Authenticode, Office macro, and ISO container inspection
│   ├── forensics.py       # File-level forensics, entropy, YARA, ADS, encrypted quarantine
│   ├── offline.py         # Offline evidence directory parser (hives, EVTX, SetupAPI, disk images)
│   ├── hid_monitor.py     # Privacy-safe HID keystroke-burst timing detector (Win32 / evdev / Quartz)
│   ├── macos.py           # macOS SPUSBDataType, diskutil, and unified log discovery engine
│   ├── payload.py         # Malware/payload, UTF-16LE, LNK, and ZIP inspection
│   ├── process.py         # Live process correlation engine (with boot-noise filter)
│   ├── memory.py          # In-memory reflective injection (VirtualQueryEx / psutil)
│   ├── network.py         # USB network adapter packet capture & DNS analysis
│   ├── win_artifacts.py   # Windows SetupAPI, EVTX (DriverFrameworks/Partition/Security), & timeline/confidence builder
│   ├── win_user_artifacts.py # MountPoints2, Portable Devices, binary LNK, Jump Lists, Prefetch, & USN Journal
│   └── id_lookup.py       # USB vendor/product ID resolution (usb.ids + hardcodes)
├── rules/
│   └── engine.py          # Threat rule engine (13 built-ins + custom JSON rules)
├── ui/
│   ├── renderer.py        # Terminal card UI + XSS-safe HTML report generator
│   └── reports.py         # PDF generation (ReportLab) + SIEM webhook forwarding
├── tests/
│   ├── test_risk.py       # Unit tests for RiskEngine
│   ├── test_suite.py      # Full test suite (Risk, Pipeline, CaseManager, Forensics, BadUSB, Phases 1-4)
│   └── test_forensics_groundtruth.py # NIST CFTT-style end-to-end ground-truth validation suite
└── main.py                # Entry point, CLI, privilege escalation, ScannerApp orchestrator
```

---

## 📊 Output & Reports

### Terminal UI

Each device renders as a detailed card showing serial number, VID/PID, manufacturer, connection timeline, confidence score, all alert categories, matched threat rules with MITRE tags, file forensics summary, and a risk level badge.

### Export Wizard

After every scan, an interactive export wizard offers:

| Option | Format | Best For |
|--------|--------|----------|
| 1 | `.txt` | Plain evidence log, documentation |
| 2 | `.html` | Styled forensic dashboard, stakeholder reports |
| 3 | `.json` | SIEM ingestion, automated pipelines |
| 4 | `.pdf` | Professional forensic reports (requires ReportLab) |
| 5 | SIEM push | Real-time platform forwarding |
| 6 | `.db` | SQLite evidence snapshot for case handoff |
| 7 | `.json` | Chain-of-Custody SHA-256 manifest (`case_manifest.json`) |

---

## 🛡️ Built-in Threat Rules (MITRE ATT&CK)

| Rule | Severity | MITRE Tags |
|------|----------|------------|
| Mass File Exfiltration | 🔴 Critical | T1052.001 |
| Exfiltration with Known User | 🔴 Critical | T1052.001, attribution |
| High-Confidence BadUSB / Rubber Ducky | 🔴 Critical | badusb, T1200, initial-access |
| HID + Storage Compound Device | 🔴 Critical | badusb, defense-evasion, T1052.001 |
| Suspicious Write Activity | 🟠 High | T1052.001 |
| Suspicious HID Host Controller | 🟠 High | badusb, T1200 |
| Bootable USB Detected | 🟠 High | T1542.001, persistence |
| Microcontroller / Attack Platform | 🟠 High | T1200, covert-hardware |
| High Risk Device (heuristic) | 🟠 High | general |
| Unknown Vendor Device | 🟡 Medium | supply-chain |
| No Serial Number | 🟡 Medium | unknown-hardware |
| Multiple Users Accessed Device | 🟡 Medium | T1078, lateral-movement |
| USB Network Adapter | 🟡 Medium | T1572, C2 |

### Writing Custom Rules

Place `.json` files in a directory and load with `--rules`:

```json
{
  "rule_name": "Suspicious Raspberry Pi",
  "description": "Raspberry Pi Foundation device — possible covert compute node.",
  "severity": "High",
  "tags": ["T1200", "covert-hardware"],
  "match": "all",
  "enabled": true,
  "conditions": [
    { "field": "vendor_id", "op": "equals", "value": "2e8a" }
  ]
}
```

**Supported operators:** `exists`, `not_exists`, `equals`, `not_equals`, `contains`, `not_contains`, `is_true`, `is_false`, `gt`, `gte`, `lt`, `lte`, `matches` (regex), `length_gt`, `length_gte`

**Addressable fields:** Any field on `USBDevice`, including nested dict paths like `properties.users` or `properties.exfiltration_alerts`.

---

## 🧪 Running Tests

```bash
# Full test suite
python -m scanner.tests.test_suite  # AegisUSB Test Suite

# Ground-truth forensic validation suite
python -m scanner.tests.test_forensics_groundtruth

# Risk engine unit tests only
python -m unittest scanner.tests.test_risk
```

**Test coverage includes:**

- **RiskEngine** — heuristic scoring, rule override, multi-signal stacking, BadUSB, anomaly, and payload alert escalation
- **Async Pipeline** — staged engine dispatch across multiple devices, crash isolation, empty device list handling
- **CaseManager** — SQLite table creation, device insert, upsert-on-conflict, artifact deduplication, clean-file exclusion
- **BehavioralBaseline & Discovery** — case-insensitive serial tracking, multi-host persistence, PnP instance ID preservation, WMI drive/bootable parsing, `ContainerID` compound BadUSB correlation, Recent `.lnk` attribution
- **PayloadDetector & FileForensics** — non-storage device skipping, AutoRun, UTF-16LE strings, `.lnk` targets, `.zip` members, Shannon entropy, double extensions, magic byte detection
- **HID Burst Detector, Rules, & Renderer** — synthetic keystroke-burst timing detection, BadUSB/Microcontroller rules, HTML escaping, uniform card widths

---

## 🗄️ Evidence Database

A AegisUSB database (`.aegisusb_case.db`) is automatically maintained in the working directory.

| Table | Contents |
|-------|----------|
| `devices` | Serial, VID/PID, vendor name, first/last seen timestamps, risk score |
| `forensic_artifacts` | Suspicious files with SHA-256 hashes, path, timestamp — SHA-256 indexed |

**Direct forensic queries:**
```bash
# List all suspicious artifacts
sqlite3 .aegisusb_case.db "SELECT * FROM forensic_artifacts WHERE suspicious=1;"

# Show all scanned devices
sqlite3 .aegisusb_case.db "SELECT serial, vendor_name, first_seen, last_seen FROM devices;"
```

---

## 🚨 Troubleshooting

### Common Issues

**Permission Denied:**
```bash
# Run as Administrator (Windows) or root (Linux)
sudo python -m scanner.main
```

**Module Import Errors:**
```bash
pip install --force-reinstall -r requirements.txt
```

**No Devices Found (Linux):**
```bash
# Confirm USB devices are visible to the kernel
ls /sys/bus/usb/devices/
```

**YARA Import Error:**
```bash
pip install yara-python
# On some systems:
pip install yara-python --pre
```

**Packet Capture Not Working:**
```bash
pip install scapy
# Requires Npcap (Windows) or libpcap (Linux) to be installed at the OS level
```

**PDF Export Fails:**
```bash
pip install reportlab
```

**Database Locked:**
- Only one instance of the scanner should run at a time
- Delete `.aegisusb_case.db` to start a fresh case database

---

## ⚖️ Legal Considerations

### Allowed Uses
- ✅ Authorized digital forensics with written permission
- ✅ Incident response on systems you own or are contracted to protect
- ✅ Security auditing of your own infrastructure
- ✅ Bug bounty programs with explicit USB/hardware scope
- ✅ Educational use in controlled lab environments
- ✅ Corporate USB policy enforcement with employee consent

### Prohibited Uses
- ❌ Unauthorized scanning of devices or systems
- ❌ Scanning systems without explicit written permission
- ❌ Exploiting discovered vulnerabilities
- ❌ Circumventing security measures
- ❌ Any malicious or harmful activities

### Legal Frameworks

Be aware of these laws in your jurisdiction:
- Computer Fraud and Abuse Act (CFAA) — USA
- Computer Misuse Act — UK
- Cybercrime Act — Various countries
- GDPR and data protection laws — EU
- Information Technology Act — India
- Local cybersecurity legislation

---

## 🛡️ Responsible Disclosure

If you discover vulnerabilities during authorized testing:

1. **Document carefully** — Note all details without further exploitation
2. **Report responsibly** — Contact the system owner immediately
3. **Follow disclosure guidelines** — Respect coordinated disclosure timelines
4. **Provide remediation advice** — Help fix the issue, not just report it
5. **Maintain confidentiality** — Do not publicize until the issue is resolved

---

## 🤝 Contributing

Contributions are welcome for:

- Additional threat detection rules and YARA signatures
- Improved vendor/device identification accuracy
- New export formats and reporting enhancements
- Performance optimizations for large device sets
- Bug fixes and stability improvements
- macOS support and discovery engine

**Guidelines:**
- Follow PEP 8 style conventions
- Add docstrings to new functions
- Include unit tests for new engines or scoring logic
- Update documentation for new features
- Maintain ethical use focus at all times

---

## 📚 Further Reading

**Recommended Resources:**
- MITRE ATT&CK Framework — [attack.mitre.org](https://attack.mitre.org)
- OWASP Testing Guide
- "The Art of Intrusion" by Kevin Mitnick
- NIST Cybersecurity Framework
- USB Rubber Ducky Documentation — Hak5
- SANS Digital Forensics & Incident Response resources
- CVE Database and USB vulnerability research

---

## ⚠️ Final Warning

**This tool performs active forensic operations that may:**

- Trigger endpoint detection and response (EDR) systems
- Be logged and monitored by enterprise security platforms
- Violate organizational device policies if used without approval
- Result in criminal prosecution if used without proper authorization
- Copy and quarantine files from connected devices

**Remember:**
- Authorization is MANDATORY
- Documentation is ESSENTIAL
- Ethical conduct is NON-NEGOTIABLE
- Legal compliance is YOUR RESPONSIBILITY

**When in doubt, DON'T SCAN. Always obtain explicit written permission first.**

---

## 📄 License

MIT License — See [LICENSE](LICENSE) file for details.

This tool is provided "as is" without warranty of any kind. Users are solely responsible for ensuring their use complies with all applicable laws and regulations.

---

*"A forensic investigator doesn't just find the evidence — they preserve the truth. Handle every device as if it will testify in court, because one day, it just might."*
