"""Print the shared advisor sections with Matplotlib when ReportLab is absent."""
from io import BytesIO
from threading import Lock
from textwrap import wrap

_LOCK = Lock()


def render(sections, private):
    from matplotlib import rc_context
    from matplotlib.backends.backend_pdf import PdfPages
    from matplotlib.figure import Figure
    from matplotlib.patches import Rectangle

    stream = BytesIO()
    width, height = 595, 842
    margin, bottom = 38, 50

    def lines(block):
        for text, size, color, bold in block:
            for line in wrap(text, width=int(815 / size), break_on_hyphens=False):
                yield line, size, color, bold

    def page(number):
        figure = Figure(figsize=(width / 72, height / 72), dpi=72)
        figure.add_artist(Rectangle((0, 1-36/height), 1, 36/height,
                                    transform=figure.transFigure, color="#124A54"))
        figure.text(margin/width, 1-23/height, "WIFI SECURITY ANALYZER    /    ADVISOR",
                    color="white", size=10, weight="bold")
        figure.text(1-margin/width, 1-23/height, "Ẩn định danh" if private else "Có định danh",
                    ha="right", size=9, color="white")
        figure.text(margin/width, 24/height, "Đánh giá cấu hình và hành vi Wi-Fi",
                    size=9, color="#405465")
        figure.text(1-margin/width, 24/height, f"Trang {number}", ha="right",
                    size=9, color="#405465")
        return figure, height-57

    with _LOCK, rc_context({"pdf.fonttype": 42, "font.family": "DejaVu Sans",
                            "text.usetex": False}), PdfPages(stream) as pdf:
        fig, y = page(1)
        for section in sections:
            if isinstance(section, int):
                y -= section
                continue
            group = list(lines(section if isinstance(section, list) else [section]))
            if y - sum(size * 1.55 for _, size, _, _ in group) < bottom:
                pdf.savefig(fig)
                fig, y = page(pdf.get_pagecount()+1)
            for line, size, color, bold in group:
                if y - size * 1.55 < bottom:
                    pdf.savefig(fig)
                    fig, y = page(pdf.get_pagecount()+1)
                fig.text(margin/width, y/height, line, size=size, color=color,
                         weight="bold" if bold else "normal", va="top", parse_math=False)
                y -= size * 1.55
        pdf.savefig(fig)
    return stream.getvalue()
