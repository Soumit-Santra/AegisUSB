"""
AegisUSB Engines: Offline Forensic Evidence Backend (--offline <evidence_dir>).

Analyzes acquired Windows/Linux forensic triage folders without touching the
live host OS:
  - setupapi.dev*.log (always supported)
  - Exported Registry hives: SYSTEM, SOFTWARE, NTUSER.DAT (via regipy / python-registry)
  - Exported Event Logs: *.evtx (via python-evtx)
  - Recent .lnk & AutomaticDestinations Jump Lists (always supported)
  - Raw / .E01 USB disk images (via pytsk3 / optional pyewf)
"""
import hashlib
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..core.device import USBDevice
from .baseline import WindowsDiscovery
from .forensics import FileForensics
from .win_artifacts import WindowsArtifactParser, _clean_serial_token, parse_filetime_bytes
from .win_user_artifacts import WindowsUserArtifactAnalyzer

log = logging.getLogger("scanner")


class OfflineEvidenceDiscovery:
    """
    Reconstructs USB device history, timelines, user attribution, and filesystem
    artifacts entirely from an offline evidence directory.
    """

    def __init__(self, evidence_dir: str):
        self.evidence_dir = os.path.abspath(evidence_dir)
        self.collection_warnings: List[str] = []

    def _warn(self, msg: str) -> None:
        if msg and msg not in self.collection_warnings:
            self.collection_warnings.append(msg)

    def _discover_files(self) -> Dict[str, List[str]]:
        """Locate forensic artifacts inside evidence_dir."""
        found: Dict[str, List[str]] = {
            "setupapi": [],
            "evtx": [],
            "system_hive": [],
            "software_hive": [],
            "ntuser_hive": [],
            "recent_dirs": [],
            "disk_images": [],
        }
        if not os.path.isdir(self.evidence_dir):
            self._warn(f"OFFLINE_DIR_MISSING: Evidence directory does not exist: {self.evidence_dir}")
            return found

        for root, dirs, files in os.walk(self.evidence_dir):
            if os.path.basename(root).lower() == "recent":
                found["recent_dirs"].append(root)
            for fname in files:
                fpath = os.path.join(root, fname)
                low = fname.lower()
                if low.startswith("setupapi.dev") and low.endswith(".log"):
                    found["setupapi"].append(fpath)
                elif low.endswith(".evtx"):
                    found["evtx"].append(fpath)
                elif low == "system":
                    found["system_hive"].append(fpath)
                elif low == "software":
                    found["software_hive"].append(fpath)
                elif low == "ntuser.dat":
                    found["ntuser_hive"].append(fpath)
                elif low.endswith((".dd", ".raw", ".img", ".e01")):
                    found["disk_images"].append(fpath)
        return found

    # 1. Offline Registry Hive Parsing (regipy or python-registry)
    def _parse_hives(
        self,
        system_hives: List[str],
        software_hives: List[str],
        ntuser_hives: List[str],
    ) -> Tuple[List[USBDevice], Dict[str, str], Dict[str, List[str]], Dict[str, str], Dict[str, str]]:
        """Parse exported SYSTEM, SOFTWARE, and NTUSER.DAT hives if regipy/Registry is installed."""
        devices: List[USBDevice] = []
        mounted_vols: Dict[str, str] = {}
        sid_to_guids: Dict[str, List[str]] = {}
        sid_to_user: Dict[str, str] = {}
        portable: Dict[str, str] = {}

        if not (system_hives or software_hives or ntuser_hives):
            return devices, mounted_vols, sid_to_guids, sid_to_user, portable

        try:
            from regipy.registry import RegistryHive
        except ImportError:
            self._warn(
                "OPTIONAL_DEP_MISSING: Registry hive file(s) found in evidence directory; "
                "install 'regipy' to parse offline SYSTEM/SOFTWARE/NTUSER.DAT hives."
            )
            return devices, mounted_vols, sid_to_guids, sid_to_user, portable

        wd = WindowsDiscovery()

        def _val_dict(subkey) -> Dict[str, Any]:
            out: Dict[str, Any] = {}
            for v in subkey.iter_values(as_json=False):
                out[v.name] = v.value
            return out

        for hive_path in system_hives:
            try:
                hive = RegistryHive(hive_path)
                # Detect active ControlSet (Select\Current -> ControlSet00N)
                cs_name = "ControlSet001"
                try:
                    sel = hive.get_key(r"Select")
                    cur_num = _val_dict(sel).get("Current", 1)
                    cs_name = f"ControlSet{int(cur_num):03d}"
                except Exception:
                    pass

                # USBSTOR, USB, HID
                for branch in ("USBSTOR", "USB", "HID"):
                    try:
                        bkey = hive.get_key(rf"{cs_name}\Enum\{branch}")
                    except Exception:
                        continue
                    for vp_sub in bkey.iter_subkeys():
                        vp_name = vp_sub.name
                        for ser_sub in vp_sub.iter_subkeys():
                            vals = _val_dict(ser_sub)
                            friendly = str(vals.get("FriendlyName") or vals.get("DeviceDesc") or "").split(";")[-1].strip()
                            mfr = str(vals.get("Mfg") or "").split(";")[-1].strip()
                            guid = str(vals.get("ClassGUID") or "").lower()
                            cid = str(vals.get("ContainerID") or "").lower()
                            props: Dict[str, Any] = {}
                            if cid and cid != wd._NULL_CONTAINER_ID:
                                props["container_id"] = cid
                            pp = vals.get("ParentIdPrefix")
                            if pp:
                                props["parent_id_prefix"] = str(pp)

                            # Offline Properties\{83da6326-...}
                            try:
                                pnode = hive.get_key(
                                    rf"{cs_name}\Enum\{branch}\{vp_name}\{ser_sub.name}"
                                    r"\Properties\{83da6326-97a6-4088-9453-a1923f573b29}"
                                )
                                for sub_id, pkey in (("0064", "reg_first_install"), ("0066", "reg_last_arrival"), ("0067", "reg_last_removal")):
                                    try:
                                        vnode = pnode.get_subkey(sub_id)
                                        raw_b = _val_dict(vnode).get("") or _val_dict(vnode).get("(default)")
                                        if isinstance(raw_b, bytes):
                                            dt = parse_filetime_bytes(raw_b)
                                            if dt:
                                                props[pkey] = dt
                                    except Exception:
                                        continue
                            except Exception:
                                pass

                            last_w = getattr(ser_sub.header, "last_modified", None)
                            if isinstance(last_w, datetime) and last_w.tzinfo is None:
                                last_w = last_w.replace(tzinfo=timezone.utc)

                            if branch == "USBSTOR":
                                v_txt = wd._parse_vp(vp_name, "vid")
                                p_txt = wd._parse_vp(vp_name, "pid")
                                devices.append(USBDevice(
                                    vendor_id="0000",
                                    product_id="0000",
                                    serial_number=wd._clean_serial(ser_sub.name),
                                    friendly_name=friendly or f"{v_txt} {p_txt}".strip() or "USB Mass Storage",
                                    vendor_name=None if v_txt in ("0000", "Unknown", "") else v_txt,
                                    product_description=None if p_txt in ("0000", "Unknown", "") else p_txt,
                                    device_class="Mass Storage",
                                    device_type="Storage",
                                    last_connect=last_w,
                                    properties=props,
                                ))
                            else:
                                dev_cls = wd.CLASS_MAP.get(guid, "HID Device" if branch == "HID" else None)
                                devices.append(USBDevice(
                                    vendor_id=wd._parse_pnp(vp_name, "VID"),
                                    product_id=wd._parse_pnp(vp_name, "PID"),
                                    serial_number=wd._clean_serial(ser_sub.name),
                                    friendly_name=friendly or "USB Device",
                                    vendor_name=mfr or None,
                                    device_class=dev_cls,
                                    device_type=wd._infer_device_type(dev_cls),
                                    last_connect=last_w,
                                    properties=props,
                                ))

                # MountedDevices Volume GUIDs
                try:
                    mkey = hive.get_key("MountedDevices")
                    for vname, raw_val in _val_dict(mkey).items():
                        m = re.search(r"Volume(\{[0-9a-fA-F-]+\})", vname)
                        if m and isinstance(raw_val, bytes):
                            mounted_vols[m.group(1).lower()] = raw_val.decode("utf-16le", errors="ignore").lower()
                except Exception:
                    pass
            except Exception as e:
                self._warn(f"HIVE_PARSE_ERROR ({os.path.basename(hive_path)}): {e}")

        for sw_path in software_hives:
            try:
                hive = RegistryHive(sw_path)
                try:
                    plist = hive.get_key(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
                    for sid_sub in plist.iter_subkeys():
                        p_img = _val_dict(sid_sub).get("ProfileImagePath")
                        if isinstance(p_img, str) and p_img.strip():
                            sid_to_user[sid_sub.name] = os.path.basename(p_img.rstrip("\\/"))
                except Exception:
                    pass
                try:
                    wpd = hive.get_key(r"Microsoft\Windows Portable Devices\Devices")
                    for dk in wpd.iter_subkeys():
                        fn = _val_dict(dk).get("FriendlyName")
                        if isinstance(fn, str) and fn.strip():
                            portable[dk.name.lower()] = fn.strip()
                except Exception:
                    pass
            except Exception as e:
                self._warn(f"HIVE_PARSE_ERROR ({os.path.basename(sw_path)}): {e}")

        for idx, nt_path in enumerate(ntuser_hives):
            try:
                hive = RegistryHive(nt_path)
                # Use parent folder username as fallback user identifier
                user_hint = os.path.basename(os.path.dirname(nt_path)) or f"offline_user_{idx}"
                sid_key = f"OFFLINE-{idx}"
                sid_to_user.setdefault(sid_key, user_hint)
                mp = hive.get_key(r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2")
                guids = [sk.name.lower() for sk in mp.iter_subkeys() if sk.name.startswith("{") and sk.name.endswith("}")]
                if guids:
                    sid_to_guids[sid_key] = guids
            except Exception as e:
                log.debug("Offline NTUSER.DAT MountPoints2 skipped (%s): %s", nt_path, e)

        return devices, mounted_vols, sid_to_guids, sid_to_user, portable

    # 2. Offline .evtx Parsing (python-evtx)
    def _parse_evtx_files(
        self, evtx_files: List[str], parser: WindowsArtifactParser
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        df_recs: List[Dict[str, Any]] = []
        part_recs: List[Dict[str, Any]] = []
        sec_recogs: List[Dict[str, Any]] = []
        sec_writes: List[Dict[str, Any]] = []

        if not evtx_files:
            return df_recs, part_recs, sec_recogs, sec_writes

        try:
            import Evtx.Evtx as evtx_mod
        except ImportError:
            self._warn(
                "OPTIONAL_DEP_MISSING: .evtx log file(s) found in evidence directory; "
                "install 'python-evtx' to parse offline Event Logs."
            )
            return df_recs, part_recs, sec_recogs, sec_writes

        for epath in evtx_files:
            low = os.path.basename(epath).lower()
            try:
                xml_chunks: List[str] = ["<Events>"]
                with evtx_mod.Evtx(epath) as log_fh:
                    for rec in log_fh.records():
                        xml_chunks.append(rec.xml())
                        if len(xml_chunks) > 3000:
                            break
                xml_chunks.append("</Events>")
                xml_blob = "\n".join(xml_chunks)

                if "driverframeworks" in low:
                    df_recs.extend(parser.parse_driver_frameworks_xml(xml_blob))
                elif "partition" in low:
                    part_recs.extend(parser.parse_partition_diagnostic_xml(xml_blob))
                elif "security" in low:
                    r, w = parser.parse_security_events_xml(xml_blob)
                    sec_recogs.extend(r)
                    sec_writes.extend(w)
            except Exception as e:
                self._warn(f"EVTX_PARSE_ERROR ({os.path.basename(epath)}): {e}")

        return df_recs, part_recs, sec_recogs, sec_writes

    # 3. Offline Raw / .E01 Disk Image Inspection (pytsk3)
    def _inspect_disk_images(self, image_paths: List[str], devices: List[USBDevice]) -> None:
        if not image_paths:
            return
        try:
            import pytsk3
        except ImportError:
            self._warn(
                "OPTIONAL_DEP_MISSING: Disk image(s) found in evidence directory; "
                "install 'pytsk3' for read-only offline disk & deleted-file forensics."
            )
            return

        for img_path in image_paths:
            try:
                img_handle = pytsk3.Img_Info(img_path)
                fs_roots: List[Any] = []
                try:
                    vol = pytsk3.Volume_Info(img_handle)
                    for part in vol:
                        if part.len > 2048 and b"Unallocated" not in part.desc:
                            try:
                                fs_roots.append(pytsk3.FS_Info(img_handle, offset=part.start * vol.info.block_size))
                            except Exception:
                                continue
                except Exception:
                    try:
                        fs_roots.append(pytsk3.FS_Info(img_handle))
                    except Exception:
                        pass

                records: List[Dict[str, Any]] = []
                for fs in fs_roots:
                    self._walk_tsk_dir(fs, "/", records, max_files=1000)

                if records:
                    img_name = os.path.basename(img_path)
                    target = next((d for d in devices if d.device_type == "Storage"), None)
                    if target is None:
                        target = USBDevice(
                            vendor_id="0000",
                            product_id="0000",
                            serial_number=f"IMAGE-{img_name}",
                            friendly_name=f"Offline Image ({img_name})",
                            device_class="Mass Storage",
                            device_type="Storage",
                            device_path=img_path,
                        )
                        devices.append(target)
                    target.file_forensics.extend(records)
                    for rec in records:
                        if rec.get("suspicious"):
                            target.payload_alerts.append({
                                "file": rec["path"],
                                "name": rec["filename"],
                                "reason": rec.get("reasons", ["Suspicious offline image file"]),
                            })
            except Exception as e:
                self._warn(f"IMAGE_INSPECT_ERROR ({os.path.basename(img_path)}): {e}")

    @staticmethod
    def _walk_tsk_dir(fs, dir_path: str, records: List[Dict[str, Any]], max_files: int = 1000) -> None:
        import pytsk3
        if len(records) >= max_files:
            return
        try:
            directory = fs.open_dir(path=dir_path)
        except Exception:
            return
        for entry in directory:
            if len(records) >= max_files:
                break
            name_b = getattr(entry.info.name, "name", b"")
            if name_b in (b".", b"..") or not name_b:
                continue
            fname = name_b.decode("utf-8", errors="replace")
            full_p = f"{dir_path.rstrip('/')}/{fname}"
            meta = getattr(entry.info, "meta", None)
            if not meta:
                continue
            if meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                OfflineEvidenceDiscovery._walk_tsk_dir(fs, full_p, records, max_files=max_files)
            elif meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                ext = os.path.splitext(fname)[1].lower()
                is_deleted = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
                h = hashlib.sha256()
                try:
                    data = entry.read_random(0, min(meta.size, 4 * 1024 * 1024))
                    h.update(data)
                except Exception:
                    data = b""
                reasons: List[str] = []
                if ext in FileForensics.SUSPICIOUS_EXTENSIONS:
                    reasons.append(f"suspicious extension: {ext}")
                if fname.lower() in FileForensics.AUTORUN_NAMES:
                    reasons.append("autorun.inf present")
                if data[:2] == b"MZ":
                    reasons.append("PE executable")
                if is_deleted:
                    reasons.append("deleted/unallocated entry")
                records.append({
                    "filename": fname,
                    "path": full_p,
                    "extension": ext,
                    "size_bytes": meta.size,
                    "size_human": FileForensics._fmt_size(meta.size),
                    "sha256": h.hexdigest(),
                    "deleted": is_deleted,
                    "suspicious": bool(reasons),
                    "reasons": reasons,
                })

    # Orchestrator
    def scan(self) -> List[USBDevice]:
        """Reconstruct devices, timelines, users, and file artifacts from evidence_dir."""
        self.collection_warnings = []
        found = self._discover_files()
        wd = WindowsDiscovery()

        devices, mounted_vols, sid_to_guids, sid_to_user, portable = self._parse_hives(
            found["system_hive"], found["software_hive"], found["ntuser_hive"]
        )

        art_parser = WindowsArtifactParser()
        setup_recs: List[Dict[str, Any]] = []
        for sp in found["setupapi"]:
            try:
                with open(sp, "r", encoding="utf-8", errors="ignore") as fh:
                    setup_recs.extend(art_parser.parse_setupapi_lines(fh.readlines()))
            except OSError as e:
                self._warn(f"SETUPAPI_READ_ERROR ({sp}): {e}")

        df_recs, part_recs, sec_recogs, sec_writes = self._parse_evtx_files(found["evtx"], art_parser)

        # Synthesize devices from setupapi/evtx when no SYSTEM hive was included
        known_keys = {
            f"{d.vendor_id}:{d.product_id}:{d.serial_number}".lower() for d in devices
        }
        for rec in setup_recs + df_recs + sec_recogs:
            vid = (rec.get("vid") or "0000").lower()
            pid = (rec.get("pid") or "0000").lower()
            ser = _clean_serial_token(rec.get("serial") or "")
            if not ser:
                continue
            key = f"{vid}:{pid}:{ser}".lower()
            if key not in known_keys:
                known_keys.add(key)
                devices.append(USBDevice(
                    vendor_id=vid,
                    product_id=pid,
                    serial_number=ser,
                    friendly_name=f"USB Device ({vid}:{pid})",
                    device_class="USB Device",
                    device_type="USB Device",
                ))

        wd._correlate_compound_badusb(devices)
        devices = wd._merge_devices(devices, [])

        user_analyzer = WindowsUserArtifactAnalyzer()
        if mounted_vols or portable:
            user_analyzer.correlate_mountpoints2(devices, mounted_vols, sid_to_guids, sid_to_user, portable)
        for rdir in found["recent_dirs"]:
            user_analyzer.correlate_lnk_and_jumplists(devices, recent_dir=rdir)

        art_parser.enrich_devices(
            devices,
            setupapi_records=setup_recs,
            df_records=df_recs,
            part_records=part_recs,
            sec_recognitions=sec_recogs,
            sec_writes=sec_writes,
            query_live_logs=False,
        )
        self._inspect_disk_images(found["disk_images"], devices)

        for w in user_analyzer.collection_warnings + art_parser.collection_warnings:
            self._warn(w)
        return devices
