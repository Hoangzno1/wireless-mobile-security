"""Read advertised security information from the Windows WLAN BSS cache."""

import ctypes as ct
import struct
import sys
from typing import NamedTuple

from core.windows_refresh import DWORD, GUID, PTR, _bind, _check, _interfaces


class Security(NamedTuple):
    pmf: str = "Unknown"
    wps: str = "Unknown"
    advertised: bool = False


def _pmf(rsn):
    # Version, group cipher, then two variable-length lists of 4-byte suites.
    if rsn[:2] != b"\x01\x00":
        return "Unknown"
    pos = 6
    for _ in range(2):
        if pos + 2 > len(rsn):
            return "Unknown"
        count = int.from_bytes(rsn[pos:pos + 2], "little")
        if not count:
            return "Unknown"
        pos += 2 + count * 4
    if pos + 2 > len(rsn):
        return "Unknown"
    # MFPC (bit 7), MFPR (bit 6). Required without capability is inconsistent.
    return {0: "Disabled", 128: "Capable", 192: "Required"}.get(rsn[pos] & 192, "Unknown")


def _wps(payload):
    """A WPS advertisement alone does not confirm an active registrar."""
    pos = 0
    selected = None
    advertised = False
    while pos < len(payload):
        if pos + 4 > len(payload):
            return False, False
        tag, length = struct.unpack_from(">HH", payload, pos)
        pos += 4
        if pos + length > len(payload):
            return False, False
        value = payload[pos:pos + length]
        pos += length
        if tag == 0x1041:  # Selected Registrar
            if selected is not None or value not in (b"\x00", b"\x01"):
                return False, False
            selected = value == b"\x01"
        elif tag == 0x104A and length == 1:  # Version
            advertised = True
        elif tag == 0x1044 and value in (b"\x01", b"\x02"):  # WPS State
            advertised = True
    return advertised or selected is not None, bool(selected)


def parse_security(ies):
    pos = 0
    rsns, fragments = [], []
    while pos + 2 <= len(ies):
        tag, length = ies[pos:pos + 2]
        pos += 2
        if pos + length > len(ies):
            break
        data = ies[pos:pos + length]
        pos += length
        if tag == 48:
            rsns.append(_pmf(data))
        elif tag == 221 and data.startswith(b"\x00\x50\xf2\x04"):
            fragments.append(data[4:])
    advertised, active = _wps(b"".join(fragments))
    return Security(rsns[0] if len(rsns) == 1 else "Unknown",
                    "Enabled" if active else "Unknown", advertised)


# WLAN_BSS_ENTRY has no pointers. Offsets in the Windows SDK layout:
# BSSID at 40, ulIeOffset and ulIeSize at 352 and 356.
_ENTRY = struct.Struct("<40x6s306xII")


def parse_list(blob):
    if len(blob) < 8:
        return
    total, count = struct.unpack_from("<II", blob)
    first_ie = 8 + count * _ENTRY.size
    if not first_ie <= total <= len(blob):
        return
    for index in range(count):
        base = 8 + index * _ENTRY.size
        mac, offset, size = _ENTRY.unpack_from(blob, base)
        start = base + offset  # relative to this entry, not the list
        if first_ie <= start and start + size <= total and 0 < size <= 65535:
            yield mac.hex(":"), parse_security(blob[start:start + size])


def _read_adapter(api, handle, key):
    buffer = PTR()
    guid = GUID.from_buffer_copy(key)
    _check(api.WlanGetNetworkBssList(handle, ct.byref(guid), None, 3, 0, None, ct.byref(buffer)))
    if not buffer.value:
        raise OSError("Windows trả danh sách BSS rỗng.")
    try:
        size = DWORD.from_address(buffer.value).value
        if not 8 <= size <= 32 * 1024 * 1024:
            raise OSError("Kích thước danh sách BSS không hợp lệ.")
        return ct.string_at(buffer, size)
    finally:
        api.WlanFreeMemory(buffer)


def read_security():
    if sys.platform != "win32":
        return {}, None
    records = {}
    errors = []
    try:
        api = ct.WinDLL("wlanapi.dll")
        _bind(api)
        api.WlanGetNetworkBssList.argtypes = [
            PTR, ct.POINTER(GUID), PTR, DWORD, ct.c_int, PTR, ct.POINTER(PTR)
        ]
        api.WlanGetNetworkBssList.restype = DWORD
        handle, version = PTR(), DWORD()
        _check(api.WlanOpenHandle(2, None, ct.byref(version), ct.byref(handle)))
        try:
            for key in _interfaces(api, handle):
                try:
                    blob = _read_adapter(api, handle, key)
                except OSError as exc:
                    errors.append(str(exc))
                    continue
                for mac, info in parse_list(blob):
                    old = records.get(mac, info)
                    records[mac] = Security(
                        old.pmf if old.pmf == info.pmf else "Unknown",
                        old.wps if old.wps == info.wps else "Unknown",
                        old.advertised or info.advertised,
                    )
        finally:
            api.WlanCloseHandle(handle, None)
    except (OSError, AttributeError) as exc:
        errors.append(str(exc))
    warning = "Không đọc đủ PMF/WPS qua Native WiFi API. " + " ".join(errors) if errors else None
    return records, warning
