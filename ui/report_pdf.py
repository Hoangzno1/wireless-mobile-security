"""Render a printable A4 summary without a browser or external font service."""
from io import BytesIO
from threading import Lock
from textwrap import wrap

_render_lock = Lock()


def render_pdf(report: str) -> bytes:
    from matplotlib.backends.backend_pdf import PdfPages
    from matplotlib.figure import Figure
    from matplotlib import rc_context

    output = BytesIO()
    with _render_lock, rc_context({"pdf.fonttype": 42}), PdfPages(output) as pdf:
        page = None
        y = 0
        number = 0
        for line in report.splitlines():
            if not line:
                y -= 5
                continue
            heading = line.startswith("#")
            size = 17 if line.startswith("# ") else 12 if heading else 10
            parts = wrap(line.lstrip("# ").replace("**", ""), width=760 // size)
            for idx, part in enumerate(parts):
                if y < (88 if heading and not idx else 55):
                    if page is not None:
                        pdf.savefig(page)
                        page.clear()
                    number += 1
                    page = Figure(figsize=(595 / 72, 842 / 72))
                    page.text(.075, .95, "WIFI SECURITY ANALYZER", fontsize=9, color="#06786f")
                    page.text(.925, .04, f"Trang {number}", ha="right", fontsize=9)
                    y = 770
                page.text(.075, y / 842, part, fontsize=size, parse_math=False,
                          family="DejaVu Sans", weight="bold" if heading else "normal",
                          color="#075e59" if heading else "#172e45")
                y -= size + 5
        if page is not None:
            pdf.savefig(page)
    return output.getvalue()
