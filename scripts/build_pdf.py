"""Build the final A4 Wireshark report and evidence appendices."""
from __future__ import annotations

import json
import hashlib
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, PageBreak, Flowable, KeepTogether, Preformatted)
from reportlab.lib.utils import ImageReader
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OUT = ROOT / "output" / "pdf" / "25120355_25120362_25120341.pdf"
TITLE = "Phân tích DNS, SMTP và Traceroute bằng Wireshark"
SUBTITLE = "Wireshark — DNS, SMTP & Traceroute Analysis"
FONT_DIR = Path("C:/Windows/Fonts")
PAGE_W, PAGE_H = A4
MARGIN = 22 * mm
TEXT_W = PAGE_W - 2 * MARGIN
NAVY = colors.HexColor("#17365D")
MID = colors.HexColor("#526579")
RULE = colors.HexColor("#6B7785")
LIGHT_RULE = colors.HexColor("#BEC7D0")


class TechnicalDoc(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if not isinstance(flowable, Paragraph):
            return
        text = flowable.getPlainText()
        style = flowable.style.name
        if style == "H1VN" or (style == "H2VN" and text.startswith("Thực nghiệm")):
            level = 0 if style == "H1VN" else 1
            anchor = "section-" + hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]
            self.canv.bookmarkPage(anchor)
            self.canv.addOutlineEntry(text, anchor, level=level, closed=False)
            self.notify("TOCEntry", (level, text, self.page-1, anchor))


class CoverPage(Flowable):
    """A restrained institutional cover, matching the supplied OOP reference."""
    def __init__(self, width, height):
        super().__init__()
        self.width, self.height = width, height

    def draw(self):
        c = self.canv
        w, h = self.width, self.height
        def centered(text, y, size, bold=False, color=NAVY):
            style = ParagraphStyle("CoverLine", fontName="TimesNewRoman-Bold" if bold else "TimesNewRoman", fontSize=size, leading=size*1.2, alignment=TA_CENTER, textColor=color)
            paragraph = Paragraph(text, style)
            _, ph = paragraph.wrap(w, 200)
            paragraph.drawOn(c, 0, y-ph)
        centered("ĐẠI HỌC QUỐC GIA THÀNH PHỐ HỒ CHÍ MINH", h-10*mm, 11.5, color=colors.HexColor("#202428"))
        centered("TRƯỜNG ĐẠI HỌC KHOA HỌC TỰ NHIÊN", h-19*mm, 14, True)
        centered("KHOA CÔNG NGHỆ THÔNG TIN", h-28*mm, 11.5, color=colors.HexColor("#202428"))
        logo = ROOT / "docs" / "assets" / "hcmus-logo.png"
        if logo.exists():
            c.drawImage(ImageReader(str(logo)), (w-39*mm)/2, h-91*mm, width=39*mm, height=39*mm, preserveAspectRatio=True, anchor="c", mask="auto")
        centered("BÁO CÁO ĐỒ ÁN 2", h-108*mm, 12, color=MID)
        centered("Mạng máy tính · HK1 / 2026–2027", h-119*mm, 13, color=colors.HexColor("#202428"))
        c.setStrokeColor(NAVY); c.setLineWidth(0.65)
        c.line(8*mm, h-138*mm, w-8*mm, h-138*mm)
        centered("Phân tích giao thức", h-149*mm, 25, True)
        centered("DNS, SMTP &amp; Traceroute", h-166*mm, 28, True)
        c.line(8*mm, h-187*mm, w-8*mm, h-187*mm)
        centered("Quan sát gói tin và đối chiếu bằng Wireshark", h-197*mm, 12, color=colors.HexColor("#202428"))
        centered("<b>Nhóm thực hiện</b><br/>25120355 · 25120362 · 25120341", 40*mm, 12, color=colors.HexColor("#202428"))
        centered("Thành phố Hồ Chí Minh, tháng 12 năm 2026", 14*mm, 10.5, color=colors.HexColor("#202428"))

# An image mapped to several experiments appears once, beside its primary use.
PRIMARY_EXPERIMENT = {
    "dns-udp-query-header.png": 1, "dns-udp-flags.png": 1,
    "dns-udp-record.png": 1, "dns-question-encoding.png": 1,
    "dns-tcp-session.png": 2, "dns-tcp-length28.png": 2,
    "dns-tcp-response76.png": 2, "dns-root-discovery.png": 4,
    "dns-root-fallback-sequence.png": 4, "dns-root-truncated.png": 4,
    "dns-root-referral.png": 5,
    "smtp-handshake-ack.png": 6, "smtp-greeting49.png": 6,
    "smtp-helo-sequence.png": 7, "smtp-250-sequence.png": 7,
    "smtp-dialogue.png": 8, "smtp-imf-endmarker.png": 8,
    "smtp-retransmission.png": 9, "smtp-fin.png": 9,
    "trace-udp-first6.png": 10, "trace-probe-ttl.png": 10,
    "trace-icmp-quote-hop1.png": 11, "trace-icmp-quote-hop3.png": 11,
    "trace-no-destination-unreachable.png": 11,
    "trace-ttl10-no-matched-reply.png": 11, "trace-ttl10-no-type11.png": 11, "trace-multipath.png": 11,
    "trace-echo-destination.png": 12,
}


def esc(value):
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def inline(value):
    """Render a restrained Markdown inline subset, keeping link labels."""
    s = str(value)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
               lambda m: m.group(1), s)
    s = esc(s)
    code = []
    def hold(match):
        code.append(match.group(1))
        return f"@@CODE{len(code)-1}@@"
    s = re.sub(r"`([^`]+)`", hold, s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", s)
    for i, fragment in enumerate(code):
        s = s.replace(f"@@CODE{i}@@", f'<font name="Consolas">{fragment}</font>')
    return re.sub(r"\s+", " ", s).strip()


def split_table_row(line):
    cells, current, in_code = [], [], False
    text = line.strip().strip("|")
    for char in text:
        if char == "`":
            in_code = not in_code
            current.append(char)
        elif char == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    cells.append("".join(current).strip())
    return cells


def column_widths(rows, ncols):
    """Allocate exact text width by observed content, with sensible bounds."""
    weights = []
    for col in range(ncols):
        longest = max((len(re.sub(r"[`*_]", "", row[col])) for row in rows if col < len(row)), default=8)
        # Numeric columns stay compact; dialogue and prose receive useful width.
        weights.append(max(4, min(24, longest ** 0.65)))
    total = sum(weights)
    return [TEXT_W * x / total for x in weights]


def make_table(rows, styles, state, leading=None):
    if not rows:
        return []
    ncols = max(len(row) for row in rows)
    normalized = [row + [""] * (ncols - len(row)) for row in rows]
    state["table"] += 1
    caption = f"Bảng {state['table']}. {state.get('heading', 'Số liệu quan sát')}"
    out = list(leading or []) + [Paragraph(esc(caption), styles["TableCaption"]), Spacer(1, 1.2 * mm)]
    data = [[Paragraph(inline(cell), styles["TableHead"] if r == 0 else styles["TableCell"])
             for cell in row] for r, row in enumerate(normalized)]
    widths = column_widths(normalized, ncols)
    if ncols == 8 and normalized[0][:4] == ["Probe", "Frame", "TTL", "IP nguồn"]:
        widths = [TEXT_W*w for w in [0.07, 0.075, 0.065, 0.16, 0.14, 0.15, 0.14, 0.20]]
    if ncols == 7 and normalized[0][0] == "Hop dự kiến trong câu hỏi":
        widths = [TEXT_W*w for w in [0.14, 0.095, 0.17, 0.105, 0.10, 0.21, 0.18]]
    if ncols == 6 and normalized[0][:3] == ["Dữ liệu", "Packet", "Seq"]:
        widths = [TEXT_W*w for w in [0.38, 0.08, 0.06, 0.14, 0.12, 0.22]]
    table = Table(data, colWidths=widths, repeatRows=1,
                  hAlign="LEFT", splitByRow=1)
    commands = [
        ("LINEABOVE", (0, 0), (-1, 0), 0.8, colors.HexColor("#263746")),
        ("LINEBELOW", (0, 0), (-1, 0), 0.55, colors.HexColor("#526579")),
        ("LINEBELOW", (0, -1), (-1, -1), 0.8, colors.HexColor("#263746")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3.2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.2),
    ]
    if len(rows) > 2:
        for r in range(2, len(rows), 2):
            commands.append(("BACKGROUND", (0, r), (-1, r), colors.HexColor("#F7F8FA")))
    table.setStyle(TableStyle(commands))
    block = list(out) + [table]
    if len(rows) <= 10:
        out = []
        out.append(KeepTogether(block))
    else:
        out.append(table)
    out.append(Spacer(1, 3 * mm))
    return out


def merge_crop_boxes(boxes, image_size):
    """Make one or two magnified, padded panels from manifest pixel boxes."""
    iw, ih = image_size
    valid = []
    for b in boxes if isinstance(boxes, list) else []:
        if not isinstance(b, (list, tuple)) or len(b) != 4:
            continue
        try:
            x, y, w, h = map(float, b)
        except (ValueError, TypeError):
            continue
        x0, y0 = max(0, x), max(0, y)
        x1, y1 = min(iw, x + w), min(ih, y + h)
        if x1 > x0 and y1 > y0:
            valid.append([x0, y0, x1-x0, y1-y0])
    if not valid:
        return [[0, 0, iw, ih]]
    # Merge overlapping/touching boxes; then keep the closest two panels if needed.
    merged = []
    for box in valid:
        did_merge = False
        for i, other in enumerate(merged):
            gap_x = max(0, max(other[0], box[0]) - min(other[0]+other[2], box[0]+box[2]))
            gap_y = max(0, max(other[1], box[1]) - min(other[1]+other[3], box[1]+box[3]))
            if gap_x < 18 and gap_y < 18:
                x0, y0 = min(other[0], box[0]), min(other[1], box[1])
                x1, y1 = max(other[0]+other[2], box[0]+box[2]), max(other[1]+other[3], box[1]+box[3])
                merged[i] = [x0, y0, x1-x0, y1-y0]
                did_merge = True
                break
        if not did_merge:
            merged.append(box)
    while len(merged) > 2:
        choices = []
        for i in range(len(merged)):
            for j in range(i+1, len(merged)):
                a, b = merged[i], merged[j]
                gx = max(0, max(a[0], b[0]) - min(a[0]+a[2], b[0]+b[2]))
                gy = max(0, max(a[1], b[1]) - min(a[1]+a[3], b[1]+b[3]))
                choices.append((gx + gy, i, j))
        _, i, j = min(choices)
        a, b = merged[i], merged[j]
        x0, y0 = min(a[0], b[0]), min(a[1], b[1])
        x1, y1 = max(a[0]+a[2], b[0]+b[2]), max(a[1]+a[3], b[1]+b[3])
        merged[i] = [x0, y0, x1-x0, y1-y0]
        del merged[j]
    return [[max(0, x-10), max(0, y-10), min(iw, x+w+20)-max(0, x-10),
             min(ih, y+h+20)-max(0, y-10)] for x, y, w, h in merged]


class EvidenceFigure(Flowable):
    """Keep genuine screenshot pixels and distinguish crops from annotations.

    Explicit panels select coherent UI regions. Boxes only annotate evidence;
    they never decide the crop for refreshed images. All panels share a scale.
    """
    def __init__(self, path, boxes, caption, number, text_width=TEXT_W, panels=None):
        super().__init__()
        from PIL import Image as PILImage
        self.path = Path(path)
        self.caption = caption
        self.number = number
        with PILImage.open(path) as im:
            self.iw, self.ih = im.size
        self.source_boxes = boxes if isinstance(boxes, list) else []
        if panels:
            self.panels = []
            for rectangle in panels:
                x, y, w, h = map(float, rectangle)
                if min(x, y) < 0 or min(w, h) <= 0 or x+w > self.iw+1 or y+h > self.ih+1:
                    raise ValueError(f"Crop panel outside screenshot: {path.name}: {rectangle}")
                self.panels.append([x, y, w, h])
        else:
            self.panels = merge_crop_boxes(boxes, (self.iw, self.ih))
        self.max_w = text_width
        self.panel_specs = []
        maximum_width = max(p[2] for p in self.panels)
        total_height = sum(p[3] for p in self.panels)
        scale = min(self.max_w/maximum_width, 151*mm/total_height, 0.30)
        self.pixel_scale = scale
        for x, y, w, h in self.panels:
            self.panel_specs.append((x, y, w, h, w*scale, h*scale, scale))
        self.width = text_width
        self.caption_style = None

    def wrap(self, availWidth, availHeight):
        self.width = min(self.max_w, availWidth)
        caption_height = self.caption_style.wrap(self.width, 1000)[1] if self.caption_style else 0
        self.caption_height = caption_height
        self.height = (sum(p[5] for p in self.panel_specs)
                       + max(0, len(self.panel_specs)-1)*1.5*mm
                       + caption_height + 2*mm)
        return self.width, self.height

    def draw(self):
        c = self.canv
        top = self.height - 1*mm
        for x, y, w, h, dw, dh, scale in self.panel_specs:
            bottom = top - dh
            left = (self.width-dw)/2
            c.saveState()
            clip = c.beginPath(); clip.rect(left, bottom, dw, dh); c.clipPath(clip, stroke=0, fill=0)
            c.drawImage(ImageReader(str(self.path)), left-x*scale,
                        bottom - (self.ih - y - h)*scale,
                        width=self.iw*scale, height=self.ih*scale,
                        preserveAspectRatio=False, mask="auto")
            c.setStrokeColor(colors.HexColor("#B52835")); c.setLineWidth(0.8)
            # Original boxes inside this crop; coordinates are top-left pixels.
            for b in self.source_boxes:
                if not isinstance(b, (list, tuple)) or len(b) != 4:
                    continue
                try:
                    bx, by, bw, bh = map(float, b)
                except (ValueError, TypeError):
                    continue
                # Clip the original red outline to this crop panel and transform it.
                ix0, iy0 = max(x, bx), max(y, by)
                ix1, iy1 = min(x+w, bx+bw), min(y+h, by+bh)
                if ix1 > ix0 and iy1 > iy0:
                    c.rect(left+(ix0-x)*scale, bottom + (y+h-iy1)*scale,
                           (ix1-ix0)*scale, (iy1-iy0)*scale, stroke=1, fill=0)
            c.restoreState()
            top = bottom - 1.5*mm
        cap = self.caption_style
        if cap:
            cap.wrap(self.width, 1000)
            cap.drawOn(c, 0, max(0, top - self.caption_height))

    def set_caption_style(self, style):
        clean_caption = str(self.caption).strip().rstrip(".")
        self.caption_style = Paragraph(f"<b>Hình {self.number}.</b> {inline(clean_caption)}.", style)


def load_manifest():
    path = ROOT / "evidence" / "manifest.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else data.get("screenshots", [])


def evidence_maps():
    entries = load_manifest()
    captions_path = ROOT / "docs" / "captions.vi.json"
    if captions_path.exists():
        try:
            captions_vi = json.loads(captions_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            captions_vi = {}
    else:
        captions_vi = {}
    by_exp, by_file = {}, {}
    localized_entries = []
    for original in entries:
        item = dict(original)
        if not isinstance(item, dict) or not item.get("file"):
            continue
        file = item["file"]
        if file in captions_vi:
            item["caption"] = captions_vi[file]
        localized_entries.append(item)
        primary = PRIMARY_EXPERIMENT.get(file)
        if primary is None:
            experiments = item.get("experiments", [])
            primary = experiments[0] if experiments else None
        if primary is not None:
            by_exp.setdefault(int(primary), []).append(item)
        by_file[file] = item
    reading_order = {
        1: ["dns-udp-query-header.png", "dns-question-encoding.png", "dns-udp-flags.png", "dns-udp-record.png"],
        4: ["dns-root-discovery.png", "dns-root-qname.png", "dns-root-fallback-sequence.png", "dns-root-truncated.png"],
        12: ["trace-echo-early.png", "trace-echo-late.png", "trace-echo-destination.png"],
    }
    for experiment, names in reading_order.items():
        rank = {name: index for index, name in enumerate(names)}
        by_exp[experiment] = sorted(by_exp.get(experiment, []), key=lambda item: rank.get(item["file"], 99))
    return localized_entries, by_exp, by_file


def strip_evidence_boilerplate(lines):
    cleaned = []
    skip_catalog = False
    for line in lines:
        if re.match(r"^#{1,3}\s+Danh mục ảnh bằng chứng", line.strip(), re.I):
            skip_catalog = True
            continue
        if skip_catalog:
            continue
        s = re.sub(r"^\s*>\s?", "", line)
        # Screenshot references are rendered as figures immediately after the experiment.
        if re.match(r"\s*(?:Ảnh|Hình|Evidence):", s, re.I):
            continue
        if re.search(r"\s(?:Ảnh|Hình|Evidence):", s, re.I):
            s = re.split(r"\s(?:Ảnh|Hình|Evidence):", s, maxsplit=1, flags=re.I)[0]
        s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
                   lambda m: m.group(1), s)
        cleaned.append(s)
    return cleaned


def parse_markdown_section(lines, styles, state):
    out, para, table_lines, list_items = [], [], [], []
    def flush_para():
        if para:
            text = " ".join(x.strip() for x in para).strip()
            if text:
                out.append(Paragraph(inline(text), styles["BodyText"]))
                out.append(Spacer(1, 1.2*mm))
            para.clear()
    def flush_list():
        if list_items:
            for item in list_items:
                out.append(Paragraph("• " + inline(item), styles["BodyText"]))
            out.append(Spacer(1, 1.5*mm)); list_items.clear()
    def flush_table():
        if table_lines:
            rows = []
            for raw in table_lines:
                cells = split_table_row(raw)
                if all(re.fullmatch(r"[:\- ]+", cell or "-") for cell in cells):
                    continue
                rows.append(cells)
            leading = []
            if out and isinstance(out[-1], Paragraph) and out[-1].style.name in ("H2VN", "H3VN"):
                leading.append(out.pop())
            out.extend(make_table(rows, styles, state, leading=leading))
            table_lines.clear()
    for raw in lines:
        line = raw.strip()
        if not line:
            flush_para(); flush_list(); flush_table(); continue
        if line.startswith("|"):
            flush_para(); flush_list(); table_lines.append(line); continue
        if line.startswith("#"):
            flush_para(); flush_list(); flush_table()
            level = min(len(line)-len(line.lstrip("#")), 3)
            heading = line[level:].strip()
            if re.match(r"Experiment\s+\d+", heading, re.I):
                heading = re.sub(r"^Experiment", "Thực nghiệm", heading, flags=re.I)
            state["heading"] = re.sub(r"[`*_]", "", heading)
            out.append(Paragraph(inline(heading), styles[f"Heading{level}"]))
            continue
        if re.match(r"^[-*+]\s+", line) or re.match(r"^\d+[.)]\s+", line):
            flush_para(); flush_table()
            list_items.append(re.sub(r"^(?:[-*+]\s+|\d+[.)]\s+)", "", line)); continue
        flush_list(); flush_table(); para.append(line)
    flush_para(); flush_list(); flush_table()
    return out


def evidence_context(context, smtp, styles):
    """One genuine terminal/stream excerpt can accompany adjacent related figures."""
    label = "Trích luồng SMTP offline" if smtp else "Console tương ứng"
    source = context.get("source", "smtp-2026.pcapng được cung cấp" if smtp else "Phụ lục A")
    out = [Paragraph(f"<b>{label}</b> · " + inline(source), styles["EvidenceSource"])]
    excerpt = context.get("excerpt", "")
    if isinstance(excerpt, list):
        excerpt = "\n".join(excerpt)
    if excerpt:
        out.append(Preformatted(excerpt.expandtabs(8), styles["ConsoleExcerpt"], maxLineLength=95, splitChars=" \t-_/.:;"))
    if context.get("note"):
        out.append(Paragraph(inline(context["note"]), styles["EvidenceNote"]))
    return out


def evidence_height(flowables, text_width):
    """Conservative height for a same-page evidence group, without rescaling."""
    return sum(f.wrap(text_width, PAGE_H)[1] + f.getSpaceBefore() + f.getSpaceAfter()
               for f in flowables)


def append_figures(story, experiment, by_exp, styles, state, text_width):
    items = by_exp.get(experiment, [])
    console_map_path = ROOT / "docs" / "evidence-console.json"
    console_map = json.loads(console_map_path.read_text(encoding="utf-8")) if console_map_path.exists() else {}
    group, group_files, group_key = [], [], None
    emitted = {"key": None, "figure": None}

    def flush_group():
        if group:
            story.append(KeepTogether(list(group)))
            state.setdefault("evidence_groups", []).append({
                "experiment": experiment, "files": list(group_files),
                "shared_console": len(group_files) > 1,
                "estimated_height_pt": round(evidence_height(group, text_width), 2),
            })
            group.clear()
            group_files.clear()

    # Leave room for normal frame padding. A group keeps the full, legible
    # screenshots and its single matching excerpt on one page.
    # Leave space for a short preceding answer too; a near-full-page group
    # otherwise strands that answer on an almost empty page.
    maximum_group_height = min(PAGE_H - 43*mm - 28, 650)
    for item in items:
        path = ROOT / "evidence" / item["file"]
        if not path.is_file():
            raise FileNotFoundError(f"Required evidence screenshot not found: {path}")
        state["figure"] += 1
        fig = EvidenceFigure(path, item.get("boxes", []), item.get("caption", path.stem),
                             state["figure"], text_width, panels=item.get("panels"))
        fig.set_caption_style(styles["FigureCaption"])
        text_px = item.get("text_px")
        printed_text_pt = float(text_px) * fig.pixel_scale if text_px is not None else None
        state.setdefault("evidence_layout", []).append({
            "file": item["file"], "figure": state["figure"],
            "source_pixels": [fig.iw, fig.ih], "panels": fig.panels,
            "points_per_pixel": round(fig.pixel_scale, 6), "source_text_px": text_px,
            "estimated_text_pt": round(printed_text_pt, 2) if printed_text_pt is not None else None,
            "text_at_least_8pt": printed_text_pt >= 8 if printed_text_pt is not None else None,
        })
        evidence = []
        if item.get("display_title"):
            evidence.append(Paragraph(inline(item["display_title"]), styles["EvidenceTitle"]))
        context = console_map.get(item["file"])
        if not context or not context.get("excerpt"):
            raise ValueError(f"Missing adjacent console excerpt for {item['file']}; populate docs/evidence-console.json")
        smtp = item["file"].startswith("smtp-")
        context_key = (smtp, json.dumps(context, ensure_ascii=False, sort_keys=True))
        evidence.extend([Spacer(1, 1*mm), fig, Spacer(1, 2*mm)])
        if (group_key != context_key or
                evidence_height(group + evidence, text_width) > maximum_group_height):
            flush_group()
        if not group:
            if context_key == emitted["key"]:
                # Same excerpt continues from the previous group: refer back instead of repeating it.
                label = "Trích luồng SMTP offline" if smtp else "Console tương ứng"
                group.append(Paragraph(f"<b>{label}</b> · như đoạn đặt trước Hình {emitted['figure']}; "
                                       + inline(context.get("source", "")), styles["EvidenceSource"]))
            else:
                group.extend(evidence_context(context, smtp, styles))
                emitted.update(key=context_key, figure=state["figure"])
            group_key = context_key
        group.extend(evidence)
        group_files.append(item["file"])
    flush_group()


def split_into_sections(md_text):
    """Keep all narrative/table content; associate figure blocks with exp headings."""
    lines = strip_evidence_boilerplate(md_text.splitlines())
    sections, current = [], []
    for line in lines:
        match = re.match(r"^##\s+(.+)$", line.strip())
        if match:
            if current:
                sections.append(current)
            current = [line]
        else:
            if current is None:
                current = []
            current.append(line)
    if current:
        sections.append(current)
    return sections


def render_part(md_path, styles, state, by_exp, text_width):
    if not md_path.exists():
        return [Paragraph(f"No se encontró {esc(md_path.name)}.", styles["BodyText"])]
    story = []
    for section in split_into_sections(md_path.read_text(encoding="utf-8", errors="replace")):
        heading = next((x.strip().lstrip("# ").strip() for x in section if x.strip().startswith("## ")), "")
        # Delete source image links and standalone image-label boilerplate before flowable conversion.
        story.extend(parse_markdown_section(section, styles, state))
        exp_match = re.search(r"(?:Experiment|Thực nghiệm)\s+(\d+)", heading, re.I)
        if exp_match:
            append_figures(story, int(exp_match.group(1)), by_exp, styles, state, text_width)
    return story


def console_appendix(styles):
    story = [PageBreak(), Paragraph("Phụ lục A — Nhật ký lệnh và phiên terminal", styles["Heading1"]),
             Paragraph("Bản ghi được chép nguyên văn từ các tệp log của lần đo; thứ tự và dấu thời gian trong từng log được giữ nguyên.", styles["BodyText"])]
    log_order = [
        ("nslookup-session.txt — phiên DNS chính 08-12-2026", ROOT / "logs" / "verified-dns-20261208" / "nslookup-session.txt"),
        ("capture-run.txt — phiên DNS chính 08-12-2026", ROOT / "logs" / "verified-dns-20261208" / "capture-run.txt"),
        ("filter-run.txt — phiên DNS chính 08-12-2026", ROOT / "logs" / "verified-dns-20261208" / "filter-run.txt"),
        ("traceroute-udp.txt", ROOT / "logs" / "traceroute-udp.txt"),
        ("traceroute-icmp.txt", ROOT / "logs" / "traceroute-icmp.txt"),
        ("trace-capture.txt", ROOT / "logs" / "trace-capture.txt"),
        ("trace-filter-note.txt — tách capture traceroute", ROOT / "logs" / "trace-filter-note.txt"),
    ]
    for title, path in log_order:
        if not path.exists():
            continue
        story.append(Paragraph(esc(title), styles["Heading2"]))
        content = path.read_text(encoding="utf-8", errors="replace").expandtabs(8)
        lines = content.splitlines()
        for start in range(0, len(lines), 12):
            chunk = "\n".join(lines[start:start+12])
            story.append(Preformatted(chunk, styles["Console"], maxLineLength=94, splitChars=" \t-_/.:;"))
    return story


def evidence_index(styles, manifest, figure_numbers, state):
    story = [PageBreak(), Paragraph("Phụ lục B — Danh mục hình bằng chứng", styles["Heading1"]),
             Paragraph("Mỗi ảnh xuất hiện một lần trong phần thực nghiệm chính; bảng này là mục lục, không lặp lại hình.", styles["BodyText"])]
    rows = [["Hình", "Tệp ảnh", "Nội dung / trường được đánh dấu", "Thực nghiệm"]]
    for item in sorted(manifest, key=lambda entry: figure_numbers.get(entry.get("file", ""), 999)):
        filename = item.get("file", "")
        exp = PRIMARY_EXPERIMENT.get(filename)
        if exp is None:
            exps = item.get("experiments", [])
            exp = exps[0] if exps else "—"
        num = figure_numbers.get(filename, "—")
        rows.append([str(num), filename, str(item.get("caption", "")), str(exp)])
    # Reuse booktabs formatter but provide an explicit, compact mapping caption.
    state["heading"] = "Danh mục hình"
    story.extend(make_table(rows, styles, state))
    return story


def methods_flowables(styles):
    methods = [
        "Báo cáo sử dụng một phiên DNS đã xác minh ngày 08-12-2026 trong `Package/dns_udp_tcp.pcapng`: 54 frame trao đổi DNS qua UDP/TCP, được lọc từ raw capture 80 frame. Frame được đánh số 1–54 trong tệp nộp; mọi tham chiếu DNS, hình và thời gian trong báo cáo đều thuộc phiên này. SMTP dùng capture `smtp-2026.pcapng` (45 frame); traceroute dùng capture UDP/ICMP trên WSL2 (188 frame, tách từ raw capture 252 frame).",
        "DNS: chạy phiên tương tác `nslookup`; lệnh gồm `server 8.8.8.8`, truy vấn `tuoitre.vn` qua UDP, `set vc` rồi truy vấn TCP, `set novc`, tra cứu NS cho `.` và A cho `a.root-servers.net`, sau đó chọn `server 198.41.0.4`, truy vấn A và lặp lại với `set debug`. Console ghi forced TCP thành công và cả hai lượt UDP TC=1 chuyển sang TCP nhận referral; toàn bộ transcript xen kẽ lệnh và output nằm ở Phụ lục A.",
        "SMTP: phân tích offline toàn bộ 45 frame trong capture được cung cấp, từ SYN đến FIN/ACK cuối. Không khởi động kết nối SMTP mới.",
        "Traceroute: WSL2, interface capture `eth0`; UDP dùng `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8`, ICMP Echo dùng `traceroute -n -I -w 0.5 -m 20 8.8.8.8`. `Package/traceroute.pcapng` có 188 frame, tách từ lần thu gốc 252 frame bằng cách loại 64 frame không thuộc traceroute (phiên nslookup cũ, NTP, ARP; chi tiết ở Phần 3); phần phân tích probe phân biệt 60 UDP probe theo payload `0x40–0x5f` và 50 Echo Request theo ID/sequence của lần chạy.",
        "DNS framing được đối chiếu với [1, 2], SMTP với [3], ICMP với [4]; các tùy chọn traceroute được kiểm tra trong manpage WSL2 [5]. Mỗi ảnh đi cùng đoạn console của chính phép đo; SMTP dùng đoạn luồng ứng dụng trích từ capture offline. Các đoạn console được lược có dấu `[...]`; bản đầy đủ được giữ ở Phụ lục A.",
    ]
    story = [Paragraph("Phương pháp và phạm vi", styles["Heading1"])]
    for paragraph in methods:
        story.extend([Paragraph(inline(paragraph), styles["BodyText"]), Spacer(1, 2*mm)])
    return story


def references(styles):
    refs = [
        "[1] P. Mockapetris. <i>Domain names — implementation and specification</i>. RFC 1035, 1987. <link href='https://www.rfc-editor.org/rfc/rfc1035' color='#17365D'>rfc-editor.org/rfc/rfc1035</link>",
        "[2] J. Dickinson et al. <i>DNS Transport over TCP — Implementation Requirements</i>. RFC 7766, 2016. <link href='https://www.rfc-editor.org/rfc/rfc7766' color='#17365D'>rfc-editor.org/rfc/rfc7766</link>",
        "[3] J. Klensin. <i>Simple Mail Transfer Protocol</i>. RFC 5321, 2008. <link href='https://www.rfc-editor.org/rfc/rfc5321' color='#17365D'>rfc-editor.org/rfc/rfc5321</link>",
        "[4] J. Postel. <i>Internet Control Message Protocol</i>. RFC 792, 1981. <link href='https://www.rfc-editor.org/rfc/rfc792' color='#17365D'>rfc-editor.org/rfc/rfc792</link>",
        "[5] Linux `traceroute(8)`, version 2.1.6 (local WSL2 manpage): options `-p`, `-I`, `-w`, `-m`; default parallel probes `-N 16`.",
    ]
    return [Paragraph("Tài liệu tham khảo", styles["Heading1"])] + [Paragraph(r, styles["Reference"]) for r in refs]


def packet_details_appendix(styles, state):
    path = ROOT / "docs" / "packet-details.md"
    if not path.exists():
        return []
    story = [PageBreak(), Paragraph("Phụ lục C — Bảng trường trích trực tiếp từ capture", styles["Heading1"])]
    content = re.sub(r"^#\s+Dữ liệu đối chiếu bổ sung\s*", "", path.read_text(encoding="utf-8", errors="replace"), count=1, flags=re.M)
    content = re.sub(r"^##\s+Kết quả kiểm tra thời gian\s*$.*?(?=^##\s|\Z)", "", content, flags=re.M|re.S)
    sections = split_into_sections(content)
    for section in sections:
        # Appendix C is data provenance, so keep its own section labels and tables.
        story.extend(parse_markdown_section(section, styles, state))
    return story


def register_fonts():
    required = {"TimesNewRoman": FONT_DIR / "times.ttf",
                "TimesNewRoman-Bold": FONT_DIR / "timesbd.ttf",
                "TimesNewRoman-Italic": FONT_DIR / "timesi.ttf",
                "Consolas": FONT_DIR / "consola.ttf",
                "Consolas-Bold": FONT_DIR / "consolab.ttf"}
    for name, path in required.items():
        if not path.exists():
            raise FileNotFoundError(f"Font required for final layout not found: {path}")
        pdfmetrics.registerFont(TTFont(name, str(path)))
    pdfmetrics.registerFontFamily("TimesNewRoman", normal="TimesNewRoman", bold="TimesNewRoman-Bold", italic="TimesNewRoman-Italic", boldItalic="TimesNewRoman-Bold")


def build():
    register_fonts()
    base = getSampleStyleSheet()
    styles = {
        "BodyText": ParagraphStyle("BodyTextVN", parent=base["BodyText"], fontName="TimesNewRoman", fontSize=11, leading=15.2, textColor=colors.HexColor("#1B1E22"), spaceAfter=3, splitLongWords=1, allowOrphans=0, allowWidows=0),
        "Heading1": ParagraphStyle("H1VN", parent=base["Heading1"], fontName="TimesNewRoman-Bold", fontSize=16, leading=20, textColor=NAVY, spaceBefore=5*mm, spaceAfter=2.5*mm, keepWithNext=True),
        "Heading2": ParagraphStyle("H2VN", parent=base["Heading2"], fontName="TimesNewRoman-Bold", fontSize=13, leading=16, textColor=colors.HexColor("#263746"), spaceBefore=4*mm, spaceAfter=2*mm, keepWithNext=True),
        "Heading3": ParagraphStyle("H3VN", parent=base["Heading3"], fontName="TimesNewRoman-Bold", fontSize=11, leading=14, textColor=colors.HexColor("#394A5A"), spaceBefore=3*mm, spaceAfter=1.5*mm, keepWithNext=True),
        "TableCell": ParagraphStyle("TableCellVN", fontName="TimesNewRoman", fontSize=9.3, leading=12, textColor=colors.HexColor("#202428"), splitLongWords=1),
        "TableHead": ParagraphStyle("TableHeadVN", fontName="TimesNewRoman-Bold", fontSize=9.3, leading=12, textColor=colors.HexColor("#162B3B"), splitLongWords=1),
        "TableCaption": ParagraphStyle("TableCaptionVN", fontName="TimesNewRoman-Bold", fontSize=9.5, leading=12, textColor=colors.HexColor("#394A5A"), spaceBefore=1*mm, alignment=TA_CENTER),
        "Reference": ParagraphStyle("ReferenceVN", fontName="TimesNewRoman", fontSize=9.3, leading=11.2, textColor=colors.HexColor("#202428"), spaceAfter=1.2*mm, keepWithNext=True),
        "FigureCaption": ParagraphStyle("FigureCaptionVN", fontName="TimesNewRoman", fontSize=9.3, leading=11.2, textColor=colors.HexColor("#333B44"), alignment=TA_CENTER, spaceBefore=0.6*mm),
        "Console": ParagraphStyle("ConsoleVN", fontName="Consolas", fontSize=8.5, leading=11, textColor=colors.HexColor("#202428"), leftIndent=2*mm, splitLongWords=1),
        "EvidenceTitle": ParagraphStyle("EvidenceTitle", fontName="TimesNewRoman-Bold", fontSize=10.5, leading=13, textColor=NAVY, spaceAfter=2*mm),
        "EvidenceSource": ParagraphStyle("EvidenceSource", fontName="TimesNewRoman", fontSize=8.5, leading=10.2, textColor=MID, spaceAfter=0.5*mm),
        "EvidenceNote": ParagraphStyle("EvidenceNote", fontName="TimesNewRoman", fontSize=8.5, leading=10.2, textColor=colors.HexColor("#394A5A"), spaceAfter=0.5*mm),
        "ConsoleExcerpt": ParagraphStyle("ConsoleExcerpt", fontName="Consolas", fontSize=8.3, leading=9.5, textColor=colors.HexColor("#202428"), leftIndent=2*mm, backColor=colors.HexColor("#F3F5F7"), borderPadding=3, spaceAfter=1.3*mm),
    }
    manifest, by_exp, by_file = evidence_maps()
    state = {"figure": 0, "table": 0, "heading": "Số liệu quan sát"}
    figure_numbers = {}
    # Count exactly the figures that will appear, in primary experiment order.
    for exp in range(1, 14):
        for item in by_exp.get(exp, []):
            if item.get("file") and (ROOT / "evidence" / item["file"]).is_file():
                state["figure"] += 1
                figure_numbers[item["file"]] = state["figure"]
    state["figure"] = 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = TechnicalDoc(str(OUT), pagesize=A4, rightMargin=MARGIN, leftMargin=MARGIN,
        topMargin=23*mm, bottomMargin=20*mm, title=SUBTITLE,
        author="25120355; 25120362; 25120341", subject="Computer Networking Project 2")
    title_style = ParagraphStyle("TitleVN", fontName="TimesNewRoman-Bold", fontSize=24, leading=29, alignment=TA_CENTER, textColor=NAVY, spaceAfter=2*mm)
    sub_style = ParagraphStyle("SubtitleVN", fontName="TimesNewRoman-Italic", fontSize=11, leading=14, alignment=TA_CENTER, textColor=MID)
    authors_style = ParagraphStyle("AuthorsVN", fontName="TimesNewRoman", fontSize=11, leading=15, alignment=TA_CENTER, textColor=colors.HexColor("#202428"))
    small_style = ParagraphStyle("FrontSmall", fontName="TimesNewRoman", fontSize=9.5, leading=13, alignment=TA_CENTER, textColor=MID)
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle("TOCPart", fontName="TimesNewRoman-Bold", fontSize=10.5, leading=12.5, textColor=NAVY, leftIndent=0, firstLineIndent=0, spaceBefore=1.6*mm, rightIndent=10*mm),
        ParagraphStyle("TOCExperiment", fontName="TimesNewRoman", fontSize=10, leading=12, textColor=colors.HexColor("#202428"), leftIndent=5*mm, firstLineIndent=0, spaceBefore=0.4*mm, rightIndent=10*mm),
    ]
    toc_title = ParagraphStyle("TOCTitle", parent=styles["Heading1"])
    story = [CoverPage(TEXT_W, PAGE_H-43*mm-14), PageBreak(),
        Paragraph("Mục lục", toc_title), Spacer(1, 3*mm), toc, PageBreak(),
        Paragraph("Tóm tắt", styles["Heading1"]),
        Paragraph(inline("Trong capture này, DNS trả cùng các bản ghi A qua UDP và TCP nhưng khác cách đóng gói; referral đầy đủ qua TCP dài 520 byte, còn phản hồi UDP bị cắt đặt cờ TC=1 và khiến client retry TCP. Capture SMTP cho phép đối chiếu Seq/Ack và lần truyền lại với các frame tiếp theo. Hai trace ghi nhận 60 UDP probe và 50 ICMP Echo Request; console ICMP dừng ở TTL 13. Kết quả được giới hạn theo capture và transcript thực tế."), styles["BodyText"]),
        Spacer(1, 3*mm)]
    story.extend(methods_flowables(styles))
    part_specs = [("docs/part1-dns.md", 1), ("docs/part2-smtp.md", 6), ("docs/part3-traceroute.md", 10)]
    for relpath, _first_exp in part_specs:
        path = ROOT / relpath
        story.append(PageBreak())
        story.extend(render_part(path, styles, state, by_exp, TEXT_W))
    story.extend([Paragraph("Thảo luận và giới hạn", styles["Heading1"]),
        Paragraph(inline("Trong phiên DNS chính, console và capture cùng ghi nhận truy vấn forced TCP thành công; hai lượt hỏi root đều nhận UDP TC=1 rồi nhận TCP referral đầy đủ (frames 37 và 49). Dòng `No answer` ứng với referral không có A record cho tên hỏi, không biểu thị mất phản hồi TCP. Thời gian truy vấn phản ánh cache, trạng thái mạng và thời điểm đo; một lần đo không đủ để kết luận UDP luôn nhanh hơn TCP. Ở traceroute, UDP in tới TTL 20 nhưng không có phản hồi đích tương ứng; ICMP Echo tới đích tại TTL 13. Kết quả chỉ áp dụng cho lần đo, không bảo đảm lặp lại trên mạng khác."), styles["BodyText"]),
        Paragraph("Kết luận", styles["Heading1"]),
        Paragraph("Các capture cho thấy DNS giữ cùng nội dung bản ghi qua hai kiểu vận chuyển, trong khi TCP thêm framing, bắt tay và đóng kết nối. Phiên DNS chính ghi đủ hai chuỗi truncation UDP và retry TCP nhận referral. Ở SMTP, Seq/Ack giúp ghép trao đổi và xác định lần truyền lại; ở traceroute, UDP và ICMP Echo nhận phản hồi khác nhau. Báo cáo đối chiếu kết luận với capture và console, đồng thời giữ giới hạn của phép đo và không suy diễn phản hồi traceroute không quan sát được.", styles["BodyText"])])
    story.extend(references(styles))
    story.extend(console_appendix(styles))
    story.extend(evidence_index(styles, manifest, figure_numbers, state))
    story.extend(packet_details_appendix(styles, state))

    def footer(canvas, page_doc):
        if page_doc.page == 1:
            return
        canvas.saveState()
        canvas.setFont("TimesNewRoman", 8); canvas.setFillColor(MID)
        canvas.drawString(MARGIN, PAGE_H-12.5*mm, "WIRESHARK · DNS, SMTP & TRACEROUTE")
        canvas.drawRightString(PAGE_W-MARGIN, PAGE_H-12.5*mm, "25120355 · 25120362 · 25120341")
        canvas.setStrokeColor(LIGHT_RULE); canvas.setLineWidth(0.35)
        canvas.line(MARGIN, PAGE_H-15*mm, PAGE_W-MARGIN, PAGE_H-15*mm)
        canvas.setStrokeColor(LIGHT_RULE); canvas.setLineWidth(0.35)
        canvas.line(MARGIN, 13*mm, PAGE_W-MARGIN, 13*mm)
        canvas.setFont("TimesNewRoman", 8.5); canvas.setFillColor(MID)
        canvas.drawString(MARGIN, 8.5*mm, "Computer Networking · Báo cáo phân tích capture")
        canvas.drawRightString(PAGE_W-MARGIN, 8.5*mm, str(page_doc.page-1))
        canvas.restoreState()
    doc.multiBuild(story, onFirstPage=footer, onLaterPages=footer)
    audit_dir = ROOT / "tmp" / "layout-refresh"
    audit_dir.mkdir(parents=True, exist_ok=True)
    audit = {"body_font": "Times New Roman", "body_font_pt": 11,
             "screenshot_target_text_pt": 8, "figures": state.get("evidence_layout", []),
             "evidence_groups": state.get("evidence_groups", [])}
    (audit_dir / "layout-audit.json").write_text(json.dumps(audit, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    too_small = [x["file"] for x in audit["figures"] if x["text_at_least_8pt"] is False]
    if too_small:
        print("Screenshot text below 8 pt: " + ", ".join(too_small), file=sys.stderr)
    return OUT


if __name__ == "__main__":
    try:
        print(build())
    except Exception as exc:
        print(f"PDF build failed: {exc}", file=sys.stderr)
        raise
