"""Per-scan Wi-Fi report. Only explicitly allowed fields reach the PDF."""
from collections import Counter
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from ai_engine.advisor_report import timeline


def pdf_report(rows, series, stamp, private=True, *, origin="Phiên hiện tại", stale=False):
    try:
        import reportlab
    except ModuleNotFoundError as exc:
        if exc.name != "reportlab":
            raise
        from ui.advisor_print import render
        return render(_sections(rows, series, stamp, private, origin, stale), private)
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, KeepTogether

    fonts = [("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
             ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
             ("/System/Library/Fonts/Supplemental/Arial.ttf",
              "/System/Library/Fonts/Supplemental/Arial Bold.ttf")]
    pair = next((p for p in fonts if all(Path(f).is_file() for f in p)), None)
    if not pair:
        raise OSError("Missing Unicode font")
    for name, path in zip(("AdvisorText", "AdvisorBold"), pair):
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, path))
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=40, rightMargin=40,
                            topMargin=60, bottomMargin=50, title="WiFi Security Advisor")
    def page(c, d):
        c.setFillColor(HexColor("#124A54"))
        c.rect(0, A4[1]-36, A4[0], 36, stroke=0, fill=1)
        c.setFillColorRGB(1,1,1)
        c.setFont("AdvisorBold", 10)
        c.drawString(40, A4[1]-23, "WIFI SECURITY ANALYZER    /    ADVISOR")
        c.setFont("AdvisorText", 9)
        c.drawRightString(A4[0]-40, A4[1]-23, "Ẩn định danh" if private else "Có định danh")
        c.setFillColor(HexColor("#405465"))
        c.drawString(40, 25, "Đánh giá cấu hình và hành vi Wi-Fi")
        c.drawRightString(A4[0]-40, 25, f"Trang {d.page}")
    def p(s, size=10, color="#223D50", bold=False):
        return Paragraph(escape(str(s)), ParagraphStyle("body", fontName="AdvisorBold" if bold else "AdvisorText",
                         fontSize=size, leading=size*1.4, textColor=HexColor(color), spaceAfter=5))
    story = _sections(rows, series, stamp, private, origin, stale)
    elements = []
    for item in story:
        if isinstance(item, list):
            elements.append(KeepTogether([p(*entry) for entry in item]))
        elif isinstance(item, int):
            elements.append(Spacer(1, item))
        else:
            elements.append(p(*item))
    doc.build(elements, onFirstPage=page, onLaterPages=page)
    return stream.getvalue()


def _sections(rows, series, stamp, private, origin, stale):
    def p(s, size=10, color="#223D50", bold=False):
        return (str(s), size, color, bold)

    counts = Counter(r["risk"] for r in rows)
    urgent = sum(any(a == "Cao" for a, _, _ in r["issues"]) for r in rows)
    valid = sum(snapshot is not None for _, snapshot in series)
    story = [p("Báo cáo bảo mật Wi-Fi", 21, "#124A54", True),
             p(f"{stamp or 'Chưa rõ thời điểm'}   /   {len(rows)} AP   /   {urgent} AP cần ưu tiên"),
             p("Rủi ro cấu hình theo AI   ·   " + "   ·   ".join(f"{k} {v}" for k,v in counts.items())),
             p(f"Lịch sử {origin} gồm {valid} lượt hợp lệ cùng nguồn. Chênh lệch tín hiệu từ "
               "20 điểm phần trăm được ghi để theo dõi. Cảnh báo không xác nhận tấn công. "
               "Báo cáo này không ghép dữ liệu lưu lượng từ tệp."),
             10]
    if stale:
        story.append(p("Windows chưa xác nhận lượt hiện tại. Lịch sử chỉ dùng các lượt hợp lệ trước đó.",
                       10, "#943515", True))
    for r in sorted(rows, key=lambda r: r["issues"][0][0] != "Cao"):
        title = r["ref"] if private else f"{r['ref']}   {r['name']}   {r['mac']}"
        block = [p(title, 13, "#12665F", True),
                 p(f"Hạng {r['grade']}   /   Điểm {r['score'] if r['score'] is not None else '—'}"
                   f"   /   AI {r['risk']}"),
                 p("   ·   ".join(f"{k} {v}" for k,v in zip(("Xác thực","Mã hóa","PMF","WPS"),r["fields"])))]
        for priority, risk, fix in r["issues"]:
            block.append(p(f"{priority}   •   {risk}. {fix}", 10, "#943515" if priority=="Cao" else "#223D50"))
        events = timeline(series, r["key"])
        if r.get("status") and not stale:
            block.append(p(f"Tab 2 · {r['status']} · {r.get('pairs') or 0} cặp đo trước"))
        block.append(p(f"Hành vi   /   {len(events)} sự kiện ghi nhận" if events else
                       "Hành vi   /   Chưa có chuỗi quan sát phù hợp", 10, "#12665F", True))
        story.append(block)
        for when, event, priority in events:
            story.append(p(f"{when}   ·   {priority}   ·   {event}", 9))
        story.append(10)
    story.append(p("Kết luận", 13, "#124A54", True))
    story.append(p("Ưu tiên xác minh các mục mức Cao, cập nhật cấu hình rồi quét lại để đối chiếu."
                   if urgent else "Chưa thấy mục mức Cao theo các tiêu chí đã xét. Tiếp tục kiểm tra các trường chưa rõ và theo dõi thay đổi."))
    return story
