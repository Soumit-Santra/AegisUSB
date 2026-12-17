"""
AegisUSB Engines: Privacy-Safe HID Keystroke-Burst Detector.

Detects automated BadUSB / Rubber Ducky keystroke injection bursts in monitor
mode purely from inter-keystroke timing intervals. Never reads, stores, or logs
any key codes, characters, or typed content.
"""
import ctypes
import logging
import platform
import statistics
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional

log = logging.getLogger("scanner")


class KeystrokeBurstDetector:
    """
    Timing-only detector for synthetic HID keystroke injection.

    Flags sustained bursts whose median inter-key interval falls below a
    configurable threshold (default <= 25 ms over 25 keystrokes, i.e. >= 40 keys/s).
    """

    def __init__(
        self,
        window_size: int = 25,
        max_median_interval_s: float = 0.025,
        cooldown_s: float = 5.0,
    ):
        self.window_size = window_size
        self.max_median_interval_s = max_median_interval_s
        self.cooldown_s = cooldown_s
        self._timestamps: Deque[float] = deque(maxlen=window_size)
        self._last_alert_ts: float = -cooldown_s

    def record_timestamp(self, ts: Optional[float] = None) -> Optional[Dict[str, float]]:
        """Record a single keydown timestamp and return alert info if a burst is detected."""
        now = time.perf_counter() if ts is None else ts
        if self._timestamps and (now - self._timestamps[-1]) > 1.0:
            self._timestamps.clear()
        self._timestamps.append(now)
        if len(self._timestamps) < self.window_size:
            return None

        intervals = [
            self._timestamps[i] - self._timestamps[i - 1]
            for i in range(1, len(self._timestamps))
        ]
        median_interval = statistics.median(intervals)
        if median_interval <= self.max_median_interval_s and (now - self._last_alert_ts) >= self.cooldown_s:
            self._last_alert_ts = now
            self._timestamps.clear()
            return {
                "keys_sampled": self.window_size,
                "median_interval_ms": round(median_interval * 1000.0, 2),
                "keys_per_sec": round(1.0 / max(median_interval, 1e-4), 1),
            }
        return None


class WindowsKeystrokeMonitor:
    """Background Win32 low-level keyboard timing monitor (no key logging)."""

    _WH_KEYBOARD_LL = 13
    _WM_KEYDOWN = 0x0100
    _WM_SYSKEYDOWN = 0x0104
    _WM_QUIT = 0x0012

    def __init__(
        self,
        on_burst: Callable[[Dict[str, float]], None],
        detector: Optional[KeystrokeBurstDetector] = None,
    ):
        self.on_burst = on_burst
        self.detector = detector or KeystrokeBurstDetector()
        self._thread: Optional[threading.Thread] = None
        self._thread_id: Optional[int] = None
        self._stop_event = threading.Event()

    def start(self) -> bool:
        if platform.system() != "Windows":
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_hook, daemon=True, name="hid-burst-monitor")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread_id and platform.system() == "Windows":
            try:
                ctypes.windll.user32.PostThreadMessageW(self._thread_id, self._WM_QUIT, 0, 0)
            except Exception:
                pass

    def _run_hook(self) -> None:
        try:
            from ctypes import wintypes

            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            self._thread_id = kernel32.GetCurrentThreadId()

            HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

            def _low_level_proc(n_code: int, w_param: int, l_param: int):
                if n_code >= 0 and w_param in (self._WM_KEYDOWN, self._WM_SYSKEYDOWN):
                    # Strictly record timestamp only; never inspect l_param / key codes.
                    hit = self.detector.record_timestamp(time.perf_counter())
                    if hit:
                        try:
                            self.on_burst(hit)
                        except Exception:
                            pass
                return user32.CallNextHookEx(None, n_code, w_param, l_param)

            hook_cb = HOOKPROC(_low_level_proc)
            hook_id = user32.SetWindowsHookExW(self._WH_KEYBOARD_LL, hook_cb, None, 0)
            if not hook_id:
                log.debug("HID burst monitor: SetWindowsHookExW unavailable.")
                return

            msg = wintypes.MSG()
            try:
                while not self._stop_event.is_set():
                    ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                    if ret <= 0:
                        break
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
            finally:
                user32.UnhookWindowsHookEx(hook_id)
        except Exception as e:
            log.debug("HID burst monitor exited: %s", e)


class LinuxKeystrokeMonitor:
    """Background Linux evdev keyboard timing monitor (optional evdev; no key logging)."""

    def __init__(
        self,
        on_burst: Callable[[Dict[str, float]], None],
        detector: Optional[KeystrokeBurstDetector] = None,
    ):
        self.on_burst = on_burst
        self.detector = detector or KeystrokeBurstDetector()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def start(self) -> bool:
        if platform.system() != "Linux":
            return False
        try:
            import evdev  # noqa: F401
        except ImportError:
            log.debug("HID burst monitor: optional 'evdev' package not installed on Linux.")
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_evdev, daemon=True, name="linux-hid-burst")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()

    def _run_evdev(self) -> None:
        try:
            import selectors
            import evdev
            from evdev import ecodes

            keyboards = []
            for path in evdev.list_devices():
                try:
                    dev = evdev.InputDevice(path)
                    caps = dev.capabilities()
                    if ecodes.EV_KEY in caps and ecodes.KEY_A in caps[ecodes.EV_KEY]:
                        keyboards.append(dev)
                except Exception:
                    continue

            if not keyboards:
                return

            sel = selectors.DefaultSelector()
            for kb in keyboards:
                sel.register(kb, selectors.EVENT_READ)

            try:
                while not self._stop_event.is_set():
                    for key, _ in sel.select(timeout=0.5):
                        dev = key.fileobj
                        for event in dev.read():
                            # Record only timestamp on keydown (value == 1); never read event.code
                            if event.type == ecodes.EV_KEY and event.value == 1:
                                hit = self.detector.record_timestamp(time.perf_counter())
                                if hit:
                                    try:
                                        self.on_burst(hit)
                                    except Exception:
                                        pass
            finally:
                sel.close()
                for kb in keyboards:
                    try:
                        kb.close()
                    except Exception:
                        pass
        except Exception as e:
            log.debug("Linux HID burst monitor exited: %s", e)


class MacOSKeystrokeMonitor:
    """Background macOS Quartz CGEventTap timing monitor (optional Quartz; no key logging)."""

    def __init__(
        self,
        on_burst: Callable[[Dict[str, float]], None],
        detector: Optional[KeystrokeBurstDetector] = None,
    ):
        self.on_burst = on_burst
        self.detector = detector or KeystrokeBurstDetector()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._loop_ref = None

    def start(self) -> bool:
        if platform.system() != "Darwin":
            return False
        try:
            import Quartz  # noqa: F401
        except ImportError:
            log.debug("HID burst monitor: optional 'pyobjc-framework-Quartz' not installed on macOS.")
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_tap, daemon=True, name="macos-hid-burst")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._loop_ref is not None:
            try:
                import Quartz
                Quartz.CFRunLoopStop(self._loop_ref)
            except Exception:
                pass

    def _run_tap(self) -> None:
        try:
            import Quartz

            def _tap_cb(_proxy, event_type, event, _refcon):
                if event_type == Quartz.kCGEventKeyDown:
                    # Strictly record timestamp only; never inspect keycode.
                    hit = self.detector.record_timestamp(time.perf_counter())
                    if hit:
                        try:
                            self.on_burst(hit)
                        except Exception:
                            pass
                return event

            tap = Quartz.CGEventTapCreate(
                Quartz.kCGSessionEventTap,
                Quartz.kCGHeadInsertEventTap,
                Quartz.kCGEventTapOptionListenOnly,
                Quartz.CGEventMaskBit(Quartz.kCGEventKeyDown),
                _tap_cb,
                None,
            )
            if not tap:
                log.debug("macOS HID burst monitor: Accessibility permissions required for CGEventTap.")
                return
            src = Quartz.CFMachPortCreateRunLoopSource(None, tap, 0)
            self._loop_ref = Quartz.CFRunLoopGetCurrent()
            Quartz.CFRunLoopAddSource(self._loop_ref, src, Quartz.kCFRunLoopCommonModes)
            Quartz.CGEventTapEnable(tap, True)
            Quartz.CFRunLoopRun()
        except Exception as e:
            log.debug("macOS HID burst monitor exited: %s", e)


def create_keystroke_monitor(
    on_burst: Callable[[Dict[str, float]], None],
    detector: Optional[KeystrokeBurstDetector] = None,
):
    """Return the platform-appropriate privacy-safe keystroke-burst monitor."""
    sys_name = platform.system()
    if sys_name == "Windows":
        return WindowsKeystrokeMonitor(on_burst=on_burst, detector=detector)
    if sys_name == "Darwin":
        return MacOSKeystrokeMonitor(on_burst=on_burst, detector=detector)
    return LinuxKeystrokeMonitor(on_burst=on_burst, detector=detector)
