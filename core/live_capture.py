"""Passive macOS monitor capture. Run explicitly in Terminal with BPF privileges.

Raw packets stay in memory. Publish a bounded, atomic snapshot for Streamlit;
the web process never runs as root and never invokes sudo.
"""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
from io import BytesIO
import json
import os
from pathlib import Path
from queue import Queue, Empty, Full
import re
import signal
import struct
import sys
import subprocess
import tempfile
from threading import Thread
import time
from uuid import uuid4

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeResp, RadioTap
from scapy.utils import PcapWriter
from core.pcap_extractor import _WindowAccumulator, inspect_pcap_access_points, extract_bssid_80211


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class MonitorStreamParser:
    """Incrementally parse classic PCAP, including partial pipe reads."""
    def __init__(self):
        self.buffer = bytearray()
        self.endian = None
        self.scale = 1e6
        self.bytes_received = 0
        self.records_received = 0
        self.decode_failures = 0

    def feed(self, chunk):
        self.bytes_received += len(chunk)
        self.buffer.extend(chunk)
        packets = []
        if self.endian is None:
            if len(self.buffer) < 24:
                return packets
            variants = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
                        b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
            if bytes(self.buffer[:4]) not in variants:
                raise ValueError("tcpdump không xuất luồng PCAP hợp lệ.")
            endian, scale = variants[bytes(self.buffer[:4])]
            major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", self.buffer[4:24])
            if (major, minor) != (2, 4) or linktype != 127:
                raise ValueError(f"Cần PCAP Radiotap (DLT 127), nhận DLT {linktype}; không dùng Ethernet thay thế.")
            self.endian, self.scale = endian, scale
            del self.buffer[:24]
        while len(self.buffer) >= 16:
            sec, fraction, captured, original = struct.unpack(self.endian + "IIII", self.buffer[:16])
            if captured > 1_048_576:
                raise ValueError("Bản ghi PCAP vượt giới hạn kích thước.")
            if len(self.buffer) < 16 + captured:
                break
            raw = bytes(self.buffer[16:16 + captured])
            del self.buffer[:16 + captured]
            self.records_received += 1
            try:
                pkt = RadioTap(raw)
                if not pkt.haslayer(Dot11):
                    raise ValueError("Không có header 802.11")
                pkt.time = sec + fraction / self.scale
                packets.append(pkt)
            except Exception:
                self.decode_failures += 1
        return packets

    def diagnostics(self):
        return dict(bytes_received=self.bytes_received, records_received=self.records_received,
                    decode_failures=self.decode_failures,
                    capture_phase="reading_records" if self.endian else "waiting_pcap_header")


class LiveWindows:
    """Bound memory and keep incomplete seconds out of published predictions."""
    def __init__(self, session_id):
        self.session_id = session_id
        self.pending = {}
        self.windows = deque(maxlen=120)
        self.beacons = {}
        self.total_packets = 0
        self.late_packets = 0
        self.closed_through = -1
        self.last_packet_at = None

    def add(self, pkt):
        if not pkt.haslayer(Dot11):
            return
        timestamp = float(pkt.time)
        second = int(timestamp)
        self.total_packets += 1
        self.last_packet_at = timestamp
        if second <= self.closed_through:
            self.late_packets += 1
            return
        # Timestamp jumps do not allocate empty windows.
        self.flush_before(second)
        self.pending.setdefault(second, _WindowAccumulator()).add_dot11_packet(pkt)
        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
            bssid = extract_bssid_80211(pkt[Dot11])
            if bssid:
                self.beacons[bssid] = (timestamp, pkt)
                if len(self.beacons) > 256:
                    oldest = min(self.beacons, key=lambda key: self.beacons[key][0])
                    del self.beacons[oldest]

    def flush_before(self, second):
        for stamp in sorted(list(self.pending)):
            if stamp >= second:
                continue
            features, _ = self.pending.pop(stamp).to_feature_dict(1.0)
            self.windows.append(dict(session_id=self.session_id,
                window_start=datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                **features))
            self.closed_through = max(self.closed_through, stamp)

    def access_points(self, now):
        self.beacons = {k: v for k, v in self.beacons.items() if now - v[0] <= 60}
        if not self.beacons:
            return []
        buffer = BytesIO()
        writer = PcapWriter(buffer, sync=True)
        for _, pkt in self.beacons.values():
            writer.write(pkt)
        writer.flush()
        raw = buffer.getvalue()
        writer.close()
        return inspect_pcap_access_points(raw)


def publish(output, payload):
    """Atomic replace so UI never reads partially written JSON."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".live-", dir=output.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            if getattr(os, "geteuid", lambda: -1)() == 0 and os.environ.get("SUDO_UID"):
                os.fchown(stream.fileno(), int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
            json.dump(payload, stream, ensure_ascii=False)
        os.replace(temporary, output)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def capture(interface, output):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]+", interface):
        raise ValueError("Tên interface không hợp lệ.")
    session_id = "live-" + uuid4().hex
    collector = LiveWindows(session_id)
    queue = Queue(maxsize=8192)
    dropped = [0]
    failure = []
    messages = deque(maxlen=12)
    parser = MonitorStreamParser()
    command = ["/usr/sbin/tcpdump", "--immediate-mode", "-I", "-i", interface, "-y", "IEEE802_11_RADIO",
               "-s", "512", "-U", "-w", "-"]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    def read_messages():
        for raw in process.stderr:
            line = raw.decode(errors="replace").strip()[:500]
            messages.append(line)
            print(line, file=sys.stderr, flush=True)
    Thread(target=read_messages, daemon=True).start()
    def read_packets():
        try:
            while True:
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    if parser.buffer:
                        raise ValueError("Luồng PCAP kết thúc giữa bản ghi.")
                    break
                for packet in parser.feed(chunk):
                    try:
                        queue.put_nowait(packet)
                    except Full:
                        dropped[0] += 1
        except Exception as exc:
            failure.append(str(exc))
    thread = Thread(target=read_packets, daemon=True)
    thread.start()
    last_publish = 0
    status, message = "running", ""
    try:
        while True:
            try:
                collector.add(queue.get(timeout=.5))
            except Empty:
                collector.flush_before(int(time.time()) - 1)
            now = time.time()
            if now - last_publish >= 2:
                publish(output, dict(schema_version=1, session_id=session_id, interface=interface,
                    status="running", updated_at=utc_now(), capture_mode="802.11_monitor",
                    windows=list(collector.windows), aps=collector.access_points(now),
                    total_packets=collector.total_packets, dropped_packets=dropped[0],
                    late_packets=collector.late_packets, last_packet_at=collector.last_packet_at,
                    diagnostics=parser.diagnostics(), capture_messages=list(messages)))
                last_publish = now
            if not thread.is_alive() and queue.empty():
                message = "\n".join(messages)[-2000:]
                status = "error"
                if failure:
                    message += "\n" + failure[-1]
                break
    except KeyboardInterrupt:
        status, message = "stopped", "Đã dừng bắt gói."
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        publish(output, dict(schema_version=1, session_id=session_id, interface=interface,
            status=status, message=message, updated_at=utc_now(), capture_mode="802.11_monitor",
            windows=list(collector.windows), aps=[], total_packets=collector.total_packets,
            dropped_packets=dropped[0], late_packets=collector.late_packets,
            last_packet_at=collector.last_packet_at, diagnostics=parser.diagnostics(),
            capture_messages=list(messages)))
        process.stdout.close()
    if status == "error":
        print(message)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description="Bắt Wi-Fi thật; monitor mode có thể ngắt kết nối Wi-Fi.")
    parser.add_argument("--interface", default="en0")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    # The app creates this private directory as the desktop user before sudo.
    if not args.output.parent.is_dir():
        parser.error("Hãy tạo thư mục output bằng tài khoản thường trước khi chạy sudo.")
    raise SystemExit(capture(args.interface, args.output))


if __name__ == "__main__":
    main()
