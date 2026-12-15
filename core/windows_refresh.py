"""Request a fresh WLAN scan before reading the Windows network list."""

import ctypes as ct
import sys
from threading import Event
from time import monotonic
from typing import Optional


DWORD = ct.c_uint32
PTR = ct.c_void_p
GUID = ct.c_ubyte * 16
ACM = 0x00000008
SCAN_COMPLETE = 7
SCAN_FAIL = 8
# Some adapters on this system deliver the completion notification after 6 s.
SCAN_TIMEOUT_SECONDS = 10.0


class _Interface(ct.Structure):
    _fields_ = [("guid", GUID), ("description", ct.c_wchar * 256), ("state", DWORD)]


class _Notification(ct.Structure):
    _fields_ = [
        ("source", DWORD), ("code", DWORD), ("guid", GUID),
        ("size", DWORD), ("data", PTR),
    ]


def _bind(dll):
    # Explicit pointer widths are essential on 64-bit Windows.
    signatures = {
        "WlanOpenHandle": [DWORD, PTR, ct.POINTER(DWORD), ct.POINTER(PTR)],
        "WlanEnumInterfaces": [PTR, PTR, ct.POINTER(PTR)],
        "WlanRegisterNotification": [PTR, DWORD, ct.c_int, PTR, PTR, PTR, PTR],
        "WlanScan": [PTR, ct.POINTER(GUID), PTR, PTR, PTR],
        "WlanCloseHandle": [PTR, PTR],
        "WlanFreeMemory": [PTR],
    }
    for name, args in signatures.items():
        fn = getattr(dll, name)
        fn.argtypes = args
        fn.restype = None if name == "WlanFreeMemory" else DWORD


def _check(code):
    if code:
        raise ct.WinError(code)


def _interfaces(api, handle):
    buffer = PTR()
    _check(api.WlanEnumInterfaces(handle, None, ct.byref(buffer)))
    try:
        # WLAN_INTERFACE_INFO_LIST begins with dwNumberOfItems and dwIndex.
        count = DWORD.from_address(buffer.value).value
        entries = (_Interface * count).from_address(buffer.value + 2 * ct.sizeof(DWORD))
        return [bytes(item.guid) for item in entries]
    finally:
        api.WlanFreeMemory(buffer)


def _request_scans(guids, request, timeout=SCAN_TIMEOUT_SECONDS):
    """Use a shared deadline for all adapters, including partially failed scans."""
    if not guids:
        return "Windows không tìm thấy bộ điều hợp WiFi."
    pending = {}
    results = {}

    def notify(message, context):
        if not message:
            return
        data = message.contents
        key = bytes(data.guid)
        if data.source == ACM and key in pending and data.code in (SCAN_COMPLETE, SCAN_FAIL):
            results.setdefault(key, data.code)
            pending[key].set()

    problems = []
    for key in guids:
        pending[key] = Event()
        code = request(key, notify)
        if code:
            problems.append("Kiểm tra quyền vị trí của Windows và ứng dụng desktop (lỗi 5)."
                            if code == 5 else f"Windows từ chối quét (mã {code}).")
            pending[key].set()
            results[key] = None
    deadline = monotonic() + timeout
    for key, event in pending.items():
        if not event.wait(max(0, deadline - monotonic())):
            problems.append(f"Hết thời gian chờ Windows xác nhận quét sau {timeout:g} giây.")
        elif results.get(key) == SCAN_FAIL:
            problems.append("Windows báo quét WiFi thất bại.")
    return " ".join(dict.fromkeys(problems)) or None


def refresh_wifi_windows() -> Optional[str]:
    """Return a warning on failure. A caller can still read the cached list."""
    if sys.platform != "win32":
        return "Quét trực tiếp chỉ hỗ trợ Windows."
    try:
        api = ct.WinDLL("wlanapi.dll")
        _bind(api)
        handle = PTR()
        version = DWORD()
        _check(api.WlanOpenHandle(2, None, ct.byref(version), ct.byref(handle)))
        callback = None
        try:
            guids = _interfaces(api, handle)

            def request(key, notify):
                nonlocal callback
                if callback is None:
                    callback = ct.WINFUNCTYPE(None, ct.POINTER(_Notification), PTR)(notify)
                    _check(api.WlanRegisterNotification(
                        handle, ACM, 0, ct.cast(callback, PTR), None, None, None
                    ))
                guid = GUID.from_buffer_copy(key)
                return api.WlanScan(handle, ct.byref(guid), None, None, None)

            return _request_scans(guids, request)
        finally:
            # Keep the Python callback alive until notifications have stopped.
            if callback is not None:
                api.WlanRegisterNotification(handle, 0, 0, None, None, None, None)
            api.WlanCloseHandle(handle, None)
    except (OSError, AttributeError) as exc:
        return f"Không thể yêu cầu Windows quét mới ({exc})."
