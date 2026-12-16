"""Thuật toán chấm điểm an toàn IEEE 802.11 (0–100, xếp hạng A–F) và phát hiện Evil Twin.

Chức năng chính:
1. Phát hiện Access Point giả mạo (Evil Twin / Rogue AP) thông qua dấu hiệu trùng SSID
   nhưng hạ cấp chuẩn xác thực hoặc thuật toán mã hóa (kèm kiểm tra bất thường tín hiệu).
2. Chấm điểm từng Access Point trên thang 0–100 dựa trên `config/security_rules.py`.
3. Tổng hợp kết quả đánh giá, lỗ hổng phát hiện và khuyến nghị khắc phục để hiển thị UI
   và truyền sang các phân hệ AI Advisor / Report Generator.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from config.security_rules import (
    AUTH_SCORES,
    AUTH_STRENGTH_RANK,
    ENCRYPTION_SCORES,
    ENCRYPTION_STRENGTH_RANK,
    EVIL_TWIN_PENALTY,
    EVIL_TWIN_SIGNAL_DIFF_THRESHOLD,
    PMF_SCORES,
    SECURITY_RECOMMENDATIONS,
    WPS_SCORES,
    get_grade_info,
    normalize_auth,
    normalize_encryption,
    normalize_pmf,
    normalize_wps,
)
from core.wifi_scanner import WiFiNetwork


@dataclass
class EvilTwinAlert:
    """Thông tin cảnh báo một Access Point nghi ngờ là Evil Twin / Rogue AP."""

    ssid: str
    suspected_bssid: str
    legitimate_bssid: str
    suspected_security: str
    legitimate_security: str
    suspected_signal: int
    legitimate_signal: int
    signal_anomaly: bool
    severity: str
    reason: str
    recommendation: str = SECURITY_RECOMMENDATIONS["EVIL_TWIN_SUSPECTED"]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScoredNetwork:
    """Kết quả đánh giá bảo mật chi tiết cho một Access Point."""

    ssid: str
    bssid: str
    authentication: str
    encryption: str
    signal_percent: int
    rssi_dbm: int
    radio_type: str
    band: str
    channel: int
    pmf_status: str
    wps_status: str
    source: str

    score: Optional[int]
    base_score: Optional[int]
    auth_score: int
    encryption_score: int
    pmf_score: int
    wps_score: int
    penalty: int

    grade: str
    risk_level: str
    risk_label: str
    color: str

    evidence: Dict[str, str]
    is_evil_twin_suspect: bool = False
    evil_twin_reason: str = ""
    findings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    wps_advertised: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _security_rank_tuple(net: WiFiNetwork) -> Tuple[int, int]:
    """Trả về cặp thứ bậc (auth_rank, enc_rank) để so sánh độ mạnh bảo mật giữa các AP."""
    auth_norm = normalize_auth(net.authentication)
    enc_norm = normalize_encryption(net.encryption)
    return (
        AUTH_STRENGTH_RANK.get(auth_norm, -1),
        ENCRYPTION_STRENGTH_RANK.get(enc_norm, -1),
    )


def detect_evil_twins(networks: List[WiFiNetwork]) -> List[EvilTwinAlert]:
    """Phát hiện các AP nghi ngờ là Evil Twin (trùng SSID nhưng hạ cấp bảo mật).

    Nguyên lý:
    - Gom nhóm tất cả các BSSID theo cùng một SSID (bỏ qua SSID ẩn).
    - Trong mỗi nhóm có >= 2 BSSID khác nhau, xác định cấu hình bảo mật mạnh nhất làm mốc tham chiếu.
    - Nếu tồn tại BSSID khác có chuẩn xác thực hoặc thuật toán mã hóa yếu hơn rõ rệt -> cảnh báo Evil Twin.
    - Kiểm tra thêm dấu hiệu phụ: AP giả mạo thường phát tín hiệu mạnh hơn đáng kể để ép client chuyển vùng.
    """
    grouped: Dict[str, List[WiFiNetwork]] = defaultdict(list)
    for net in networks:
        ssid_clean = (net.ssid or "").strip()
        if (
            not ssid_clean
            or ssid_clean == "<Hidden SSID>"
            or ssid_clean.startswith("<SSID ẩn bởi macOS")
            or (net.source == "live_macos" and net.bssid.startswith("02:ca:fe:00:"))
        ):
            continue
        if net.bssid and min(_security_rank_tuple(net)) >= 0:
            grouped[ssid_clean].append(net)

    alerts: List[EvilTwinAlert] = []
    for ssid, aps in grouped.items():
        # Chỉ xét khi có ít nhất 2 BSSID khác nhau cùng phát một SSID
        unique_bssids = {ap.bssid.lower() for ap in aps}
        if len(unique_bssids) < 2:
            continue

        # Chọn AP có bảo mật mạnh nhất làm tham chiếu hợp lệ
        best_ap = max(aps, key=_security_rank_tuple)
        best_auth_rank, best_enc_rank = _security_rank_tuple(best_ap)

        # Nếu AP mạnh nhất không rõ chuẩn bảo mật thì bỏ qua so sánh
        if best_auth_rank < 0:
            continue

        best_auth_norm = normalize_auth(best_ap.authentication)
        best_enc_norm = normalize_encryption(best_ap.encryption)

        for ap in aps:
            if ap.bssid.lower() == best_ap.bssid.lower():
                continue

            ap_auth_rank, ap_enc_rank = _security_rank_tuple(ap)
            if ap_auth_rank < 0:
                continue

            auth_downgraded = ap_auth_rank < best_auth_rank
            enc_downgraded = (
                ap_auth_rank == best_auth_rank
                and ap_enc_rank >= 0
                and best_enc_rank >= 0
                and ap_enc_rank < best_enc_rank
            )

            if not (auth_downgraded or enc_downgraded):
                continue

            ap_auth_norm = normalize_auth(ap.authentication)
            ap_enc_norm = normalize_encryption(ap.encryption)
            sig_diff = ap.signal_percent - best_ap.signal_percent
            signal_anomaly = sig_diff >= EVIL_TWIN_SIGNAL_DIFF_THRESHOLD

            if ap_auth_norm in {"Open", "WEP"} or (best_auth_rank - ap_auth_rank) >= 2:
                severity = "Critical"
            else:
                severity = "High"

            reason_parts = [
                f"Trùng SSID '{ssid}' nhưng hạ cấp bảo mật từ "
                f"{best_auth_norm}/{best_enc_norm} (BSSID {best_ap.bssid}) "
                f"xuống {ap_auth_norm}/{ap_enc_norm} (BSSID {ap.bssid})."
            ]
            if signal_anomaly:
                reason_parts.append(
                    f"Cường độ tín hiệu cao bất thường ({ap.signal_percent}% so với {best_ap.signal_percent}%), "
                    "chênh lệch này cũng có thể do vị trí đo."
                )

            alerts.append(
                EvilTwinAlert(
                    ssid=ssid,
                    suspected_bssid=ap.bssid,
                    legitimate_bssid=best_ap.bssid,
                    suspected_security=f"{ap_auth_norm} / {ap_enc_norm}",
                    legitimate_security=f"{best_auth_norm} / {best_enc_norm}",
                    suspected_signal=ap.signal_percent,
                    legitimate_signal=best_ap.signal_percent,
                    signal_anomaly=signal_anomaly,
                    severity=severity,
                    reason=" ".join(reason_parts) + " Cần xác minh với quản trị viên.",
                )
            )

    return alerts


def score_network(
    network: WiFiNetwork,
    evil_twin_alert: Optional[EvilTwinAlert] = None,
) -> ScoredNetwork:
    """Chấm điểm bảo mật thang 0–100 và xếp hạng A–F cho một Access Point."""
    auth_norm = normalize_auth(network.authentication)
    enc_norm = normalize_encryption(network.encryption)
    pmf_norm = normalize_pmf(network.pmf_status, auth_norm)
    wps_norm = normalize_wps(network.wps_status)

    supplied = "simulated" if network.source == "simulation" else "observed"
    values = dict(authentication=auth_norm, encryption=enc_norm, pmf_status=pmf_norm, wps_status=wps_norm)
    evidence = {k: "unknown" if v == "Unknown" else supplied for k, v in values.items()}
    if network.source == "live_macos" and enc_norm != "Unknown":
        evidence["encryption"] = "inferred"
    if normalize_pmf(network.pmf_status) == "Unknown" and pmf_norm != "Unknown":
        evidence["pmf_status"] = "inferred"
    missing = [label for key, label in (("authentication", "xác thực"), ("encryption", "mã hóa"))
               if evidence[key] == "unknown"]

    auth_score = AUTH_SCORES.get(auth_norm, AUTH_SCORES["Unknown"])
    encryption_score = ENCRYPTION_SCORES.get(enc_norm, ENCRYPTION_SCORES["Unknown"])
    pmf_score = PMF_SCORES.get(pmf_norm, PMF_SCORES["Unknown"])
    wps_score = WPS_SCORES.get(wps_norm, WPS_SCORES["Unknown"])

    base_score = auth_score + encryption_score + pmf_score + wps_score
    penalty = 0
    findings: List[str] = []
    recommendations: List[str] = []

    # Phân tích lỗ hổng theo chuẩn xác thực
    if auth_norm == "Open":
        findings.append("Mạng mở (Open) không có xác thực — toàn bộ lưu lượng không mã hóa có thể bị nghe lén.")
        recommendations.append(SECURITY_RECOMMENDATIONS["OPEN_NETWORK"])
    elif auth_norm == "WEP":
        findings.append("Sử dụng chuẩn WEP lỗi thời — dễ dàng bị bẻ khóa bằng Aircrack-ng trong vài phút.")
        recommendations.append(SECURITY_RECOMMENDATIONS["WEP_DEPRECATED"])
    elif auth_norm.startswith("WPA") and not auth_norm.startswith(("WPA2", "WPA3")):
        findings.append("Sử dụng chuẩn WPA đời cũ — tồn tại nhiều điểm yếu mật mã.")
        recommendations.append(SECURITY_RECOMMENDATIONS["WPA_LEGACY"])

    # Phân tích lỗ hổng theo thuật toán mã hóa
    if enc_norm == "TKIP":
        findings.append("Mã hóa TKIP yếu, dễ bị tấn công phân tích gói tin.")
        recommendations.append(SECURITY_RECOMMENDATIONS["TKIP_WEAK"])
    elif enc_norm == "None" and auth_norm != "Open":
        findings.append("Không bật mã hóa dữ liệu trên tầng liên kết.")
        recommendations.append(SECURITY_RECOMMENDATIONS["OPEN_NETWORK"])

    # Phân tích 802.11w PMF
    if pmf_norm == "Disabled":
        findings.append("802.11w PMF đang tắt — dễ bị tấn công ngắt kết nối (Deauthentication Flood).")
        recommendations.append(SECURITY_RECOMMENDATIONS["PMF_DISABLED"])

    # Phân tích WPS
    if wps_norm == "Enabled":
        findings.append("WPS đang mở phiên đăng ký." if network.wps_advertised else "WPS đang bật.")
        recommendations.append("Kiểm tra cấu hình WPS và tắt nếu không sử dụng.")

    # Xử lý cảnh báo Evil Twin
    is_evil_twin = evil_twin_alert is not None
    evil_twin_reason = ""
    if evil_twin_alert is not None:
        penalty = EVIL_TWIN_PENALTY
        evil_twin_reason = evil_twin_alert.reason
        findings.insert(0, f"[Nghi ngờ Evil Twin] {evil_twin_alert.reason}")
        recommendations.insert(0, evil_twin_alert.recommendation)

    final_score = max(0, min(100, base_score - penalty))
    # AP bị nghi ngờ Evil Twin luôn bị giới hạn tối đa 25 điểm (Xếp hạng F - Nguy hiểm)
    if is_evil_twin:
        final_score = min(final_score, 25)

    grade_info = get_grade_info(final_score)

    # Khử trùng lặp khuyến nghị nhưng vẫn giữ thứ tự ưu tiên
    if missing:
        final_score = base_score = None
        grade_info = dict(grade="N/A", risk_level="InsufficientData",
                          risk_label="Chưa đủ dữ liệu", color="#64748b")
        findings.insert(0, "Chưa đủ dữ liệu để xếp hạng. Thiếu " + " và ".join(missing) + ".")
        recommendations.append("Kiểm tra lại thông tin xác thực và mã hóa của AP.")
    uncertain = [name for key, name in (("pmf_status", "PMF"), ("wps_status", "WPS"))
                 if evidence[key] in {"inferred", "unknown"}]
    if uncertain:
        fields = ", ".join(uncertain)
        findings.append(f"Chưa xác minh trực tiếp {fields}.")
        recommendations.append(f"Đối chiếu {fields} trong cấu hình của AP.")
    unique_recs = list(dict.fromkeys(recommendations))
    if not findings:
        findings.append("Chưa ghi nhận cảnh báo theo các tiêu chí đã kiểm tra.")

    return ScoredNetwork(
        ssid=network.ssid,
        bssid=network.bssid,
        authentication=auth_norm,
        encryption=enc_norm,
        signal_percent=network.signal_percent,
        rssi_dbm=network.rssi_dbm,
        radio_type=network.radio_type,
        band=network.band,
        channel=network.channel,
        pmf_status=pmf_norm,
        wps_status=wps_norm,
        source=network.source,
        evidence=evidence,
        score=final_score,
        base_score=base_score,
        auth_score=auth_score,
        encryption_score=encryption_score,
        pmf_score=pmf_score,
        wps_score=wps_score,
        penalty=penalty,
        grade=grade_info["grade"],
        risk_level=grade_info["risk_level"],
        risk_label=grade_info["risk_label"],
        color=grade_info["color"],
        is_evil_twin_suspect=is_evil_twin,
        evil_twin_reason=evil_twin_reason,
        findings=findings,
        recommendations=unique_recs,
        wps_advertised=network.wps_advertised,
    )


def evaluate_networks(networks: List[WiFiNetwork]) -> Dict[str, Any]:
    """Đánh giá toàn diện danh sách mạng WiFi quét được.

    Returns:
        Dict gồm:
            - `scored_networks`: List[ScoredNetwork] (sắp xếp ưu tiên rủi ro cao nhất lên đầu)
            - `evil_twin_alerts`: List[EvilTwinAlert]
            - `summary`: Dict thống kê tổng quan (tổng AP, điểm TB, số Evil Twin, phân bố hạng A–F)
    """
    alerts = detect_evil_twins(networks)
    alert_map: Dict[Tuple[str, str], EvilTwinAlert] = {
        (a.ssid, a.suspected_bssid.lower()): a for a in alerts
    }

    scored: List[ScoredNetwork] = []
    for net in networks:
        matched_alert = alert_map.get(((net.ssid or "").strip(), (net.bssid or "").lower()))
        scored.append(score_network(net, matched_alert))

    # Sắp xếp: Evil Twin lên đầu -> điểm tăng dần (nguy hiểm nhất trước) -> tín hiệu giảm dần
    scored.sort(key=lambda item: (not item.is_evil_twin_suspect, item.score if item.score is not None else 101, -item.signal_percent))

    grade_dist = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
    for item in scored:
        if item.grade in grade_dist:
            grade_dist[item.grade] += 1

    total = len(scored)
    scores = [item.score for item in scored if item.score is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else None
    high_risk_count = sum(1 for item in scored if item.grade in {"D", "F"})
    safe_count = sum(1 for item in scored if item.grade in {"A", "B"})

    summary = {
        "total_aps": total,
        "rated_count": len(scores),
        "unrated_count": total - len(scores),
        "average_score": avg_score,
        "evil_twin_count": len(alerts),
        "high_risk_count": high_risk_count,
        "safe_count": safe_count,
        "grade_distribution": grade_dist,
    }

    return {
        "scored_networks": scored,
        "evil_twin_alerts": alerts,
        "summary": summary,
    }
