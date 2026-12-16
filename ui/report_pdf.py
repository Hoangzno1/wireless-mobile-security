"""Unicode ReportLab summary with escaped input."""
from io import BytesIO
from threading import Lock
from xml.sax.saxutils import escape
_render_lock = Lock()


def render_pdf(report: str) -> bytes:
    from matplotlib import font_manager
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    with _render_lock:
        for name, weight in (("SummaryText", "normal"), ("SummaryBold", "bold")):
            if name not in pdfmetrics.getRegisteredFontNames():
                path = font_manager.findfont(font_manager.FontProperties(family="DejaVu Sans", weight=weight))
                pdfmetrics.registerFont(TTFont(name, path))
        output = BytesIO()
        story = []
        for line in report.splitlines():
            if not line.strip():
                story.append(Spacer(1, 6))
                continue
            heading = line.startswith("#")
            style = ParagraphStyle("summary", fontName="SummaryBold" if heading else "SummaryText",
                                   fontSize=14 if heading else 10, leading=19 if heading else 14, spaceAfter=6)
            story.append(Paragraph(escape(line.lstrip("# ").replace("**", "")), style))
        SimpleDocTemplate(output, title="Wi-Fi Security Report").build(story)
        return output.getvalue()
