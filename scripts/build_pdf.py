"""Build the group's printable A4 PDF from written analysis and available evidence."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, PageBreak, Image, KeepTogether, Flowable)
from reportlab.lib.utils import ImageReader

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OUT = ROOT / "output" / "pdf" / "25120355_25120362_25120341.pdf"
TITLE = "Wireshark — DNS, SMTP & Traceroute Analysis"
FONT = Path("C:/Windows/Fonts")


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def inline(s):
    s = esc(s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    code = []
    def hold(match):
        code.append(match.group(1))
        return f"@@CODE{len(code)-1}@@"
    s = re.sub(r"`([^`]+)`", hold, s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"\*([^*]+)\*", r"<i>\1</i>", s)
    for i, value in enumerate(code):
        s = s.replace(f"@@CODE{i}@@", f'<font name="Mono">{value}</font>')
    return s


def split_table_row(line):
    """Split Markdown table cells at pipes outside inline code spans."""
    text = line.strip().strip("|")
    cells, current, in_code = [], [], False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "`":
            in_code = not in_code
            current.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    cells.append("".join(current).strip())
    return cells


def markdown_flowables(text, styles):
    """Small safe Markdown subset: headings, paragraphs, lists and pipe tables."""
    out, para, table_lines, list_items = [], [], [], []
    def flush_para():
        if para:
            out.append(Paragraph(" ".join(inline(x.strip()) for x in para), styles["BodyText"]))
            out.append(Spacer(1, 3 * mm)); para.clear()
    def flush_list():
        if list_items:
            for item in list_items:
                out.append(Paragraph("• " + inline(item), styles["BodyText"]))
            out.append(Spacer(1, 2 * mm)); list_items.clear()
    def flush_table():
        if table_lines:
            data = []
            for line in table_lines:
                cells = split_table_row(line)
                if all(re.fullmatch(r"[:\- ]+", c or "-") for c in cells):
                    continue
                data.append([Paragraph(inline(c), styles["Small"]) for c in cells])
            if data:
                t = Table(data, repeatRows=1, hAlign="LEFT")
                t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e8eef5")),
                    ("GRID",(0,0),(-1,-1),0.4,colors.HexColor("#c5ced8")),
                    ("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),5),
                    ("RIGHTPADDING",(0,0),(-1,-1),5),("TOPPADDING",(0,0),(-1,-1),4),
                    ("BOTTOMPADDING",(0,0),(-1,-1),4)]))
                out.extend([t, Spacer(1, 4 * mm)])
            table_lines.clear()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            flush_para(); flush_list(); flush_table(); continue
        if line.startswith("|"):
            flush_para(); flush_list(); table_lines.append(line); continue
        if line.startswith("#"):
            flush_para(); flush_list(); flush_table()
            level = min(len(line) - len(line.lstrip("#")), 3)
            out.append(Paragraph(inline(line[level:].strip()), styles[f"Heading{level}"]))
            continue
        if re.match(r"^[-*+]\s+", line) or re.match(r"^\d+[.)]\s+", line):
            flush_para(); flush_table(); list_items.append(re.sub(r"^(?:[-*+]\s+|\d+[.)]\s+)", "", line)); continue
        flush_list(); flush_table(); para.append(line)
    flush_para(); flush_list(); flush_table()
    return out


def compact_results(styles):
    path = ROOT / "output" / "analysis.json"
    if not path.exists():
        return [Paragraph("No analysis.json found. Capture results are unavailable.", styles["BodyText"])]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [Paragraph("Could not read analysis.json: " + esc(exc), styles["BodyText"])]
    out = []
    for section, title in (("dns", "DNS"), ("smtp", "SMTP"), ("traceroute", "Traceroute")):
        value = data.get(section)
        out.append(Paragraph(title, styles["Heading2"]))
        if not isinstance(value, dict):
            out.append(Paragraph("Analysis unavailable; no capture result provided.", styles["Missing"]))
            continue
        state = value.get("status", "STATUS NOT PROVIDED")
        out.append(Paragraph("Status: <b>" + inline(state) + "</b>", styles["BodyText"]))
        if state == "MISSING_CAPTURE":
            out.append(Paragraph("Capture not provided; no experiment result is inferred.", styles["Missing"]))
            continue
        rows = [[Paragraph("Field", styles["Small"]), Paragraph("Observed value", styles["Small"])]]
        skip = {"packets", "source", "status", "reference", "frames", "probes", "responses", "hops", "transcript", "sequence_ack_checks"}
        analysis = value.get("analysis")
        def walk(obj, prefix="", depth=0):
            if len(rows) >= 22 or depth > 3:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k in skip: continue
                    walk(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
            elif isinstance(obj, list):
                if obj:
                    rows.append([Paragraph(inline(prefix), styles["Small"]), Paragraph(f"{len(obj)} observed entries", styles["Small"])])
            elif isinstance(obj, (str, int, float, bool)) or obj is None:
                rendered = "(not recorded)" if obj is None or obj == "" else str(obj)
                if len(rendered) > 240: rendered = rendered[:237] + "..."
                rows.append([Paragraph(inline(prefix), styles["Small"]), Paragraph(inline(rendered), styles["Small"])])
        walk(analysis)
        if len(rows) == 1:
            out.append(Paragraph("Analyzer returned no concise summary fields.", styles["BodyText"]))
        else:
            t = Table(rows, colWidths=[52*mm, 112*mm], repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e8eef5")),
                ("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#ccd4dd")),
                ("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),5),
                ("RIGHTPADDING",(0,0),(-1,-1),5),("TOPPADDING",(0,0),(-1,-1),4),
                ("BOTTOMPADDING",(0,0),(-1,-1),4)]))
            out.extend([t, Spacer(1, 4*mm)])
        if value.get("error"):
            out.append(Paragraph("Analysis error: " + inline(value["error"]), styles["Missing"]))
    return out


def evidence_flowables(styles):
    folder = ROOT / "evidence"
    images = []
    manifest_path = folder / "manifest.json"
    manifest_entries = {}
    if manifest_path.exists():
        try:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            items = manifest_data if isinstance(manifest_data, list) else manifest_data.get("screenshots", [])
            manifest_entries = {item.get("file"): item for item in items if isinstance(item, dict) and item.get("file")}
        except (OSError, ValueError, AttributeError):
            manifest_entries = {}
    images = sorted(folder.glob("*.png")) if folder.exists() else []
    if not images:
        return [Paragraph("No evidence/*.png screenshots found. Add screenshots with the answering field/value visibly highlighted, circled, or boxed.", styles["Missing"])]
    out = []
    index_rows = [[Paragraph("Screenshot", styles["Small"]), Paragraph("Caption / marked evidence", styles["Small"]), Paragraph("Experiment mapping", styles["Small"])]]
    for number, path in enumerate(images, 1):
        try:
            item = manifest_entries.get(path.name, {})
            caption = str(item.get("caption", path.stem))
            exps = item.get("experiments", [])
            exp_text = ", ".join(str(x) for x in exps) if isinstance(exps, list) else str(exps)
            index_rows.append([Paragraph(f"{number}. {esc(path.name)}", styles["Small"]),
                               Paragraph(esc(caption), styles["Small"]), Paragraph(esc(exp_text or "Not mapped"), styles["Small"])])
            image = AnnotatedScreenshot(path, item.get("boxes", []), caption)
            out.extend([KeepTogether([Paragraph(f"{number}. {esc(caption)}", styles["Caption"]), image]), Spacer(1, 5*mm)])
        except Exception as exc:
            out.append(Paragraph(f"Could not embed {esc(path.name)}: {esc(exc)}", styles["Missing"]))
    out.insert(0, Paragraph("Evidence index", styles["Heading2"]))
    index = Table(index_rows, colWidths=[38*mm, 80*mm, 46*mm], repeatRows=1)
    index.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e8eef5")),
        ("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#ccd4dd")),("VALIGN",(0,0),(-1,-1),"TOP"),
        ("LEFTPADDING",(0,0),(-1,-1),5),("RIGHTPADDING",(0,0),(-1,-1),5),
        ("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4)]))
    out.insert(1, index)
    return out


class AnnotatedScreenshot(Flowable):
    """Draw original screenshot pixels and manifest boxes in PDF coordinates."""
    def __init__(self, path, boxes, caption, max_width=165*mm, max_height=175*mm):
        super().__init__()
        from PIL import Image as PILImage
        self.path = Path(path)
        self.boxes = boxes if isinstance(boxes, list) else []
        self.caption = caption
        with PILImage.open(self.path) as im:
            self.pixel_width, self.pixel_height = im.size
        scale = min(max_width / self.pixel_width, max_height / self.pixel_height)
        self.width = self.pixel_width * scale
        self.height = self.pixel_height * scale

    def draw(self):
        c = self.canv
        c.drawImage(ImageReader(str(self.path)), 0, 0, width=self.width, height=self.height,
                    preserveAspectRatio=True, mask="auto")
        sx, sy = self.width / self.pixel_width, self.height / self.pixel_height
        c.saveState()
        c.setStrokeColor(colors.HexColor("#e11d48"))
        c.setLineWidth(2.2)
        for box in self.boxes:
            if not isinstance(box, (list, tuple)) or len(box) != 4:
                continue
            try:
                x, y, w, h = (float(v) for v in box)
            except (ValueError, TypeError):
                continue
            # Manifest coordinates are native-image pixels measured from top-left.
            x0 = max(0, min(self.width, x * sx))
            y0 = max(0, min(self.height, self.height - (y + h) * sy))
            rw = max(0, min(self.width - x0, w * sx))
            rh = max(0, min(self.height - y0, h * sy))
            if rw > 0 and rh > 0:
                c.rect(x0, y0, rw, rh, stroke=1, fill=0)
        c.restoreState()


def build():
    if FONT.exists():
        pdfmetrics.registerFont(TTFont("Arial", str(FONT / "arial.ttf")))
        pdfmetrics.registerFont(TTFont("Arial-Bold", str(FONT / "arialbd.ttf")))
        pdfmetrics.registerFont(TTFont("Mono", str(FONT / "arial.ttf")))
        base, bold = "Arial", "Arial-Bold"
    else:
        base, bold = "Helvetica", "Helvetica-Bold"
        pdfmetrics.registerFont(TTFont("Mono", str(FONT / "arial.ttf"))) if (FONT / "arial.ttf").exists() else None
    styles = getSampleStyleSheet()
    for key, font, size, leading in (("BodyText",base,9.3,13),("Heading1",bold,17,21),("Heading2",bold,12.5,16),("Heading3",bold,10.5,14)):
        styles[key].fontName = font
        styles[key].fontSize = size
        styles[key].leading = leading
    styles["BodyText"].spaceAfter = 2
    styles["BodyText"].wordWrap = "CJK"
    styles["Heading1"].textColor = colors.HexColor("#17365d")
    styles["Heading1"].spaceBefore, styles["Heading1"].spaceAfter, styles["Heading1"].keepWithNext = 10, 7, True
    styles["Heading2"].textColor = colors.HexColor("#24476a")
    styles["Heading2"].spaceBefore, styles["Heading2"].spaceAfter, styles["Heading2"].keepWithNext = 8, 5, True
    styles["Heading3"].spaceBefore, styles["Heading3"].spaceAfter, styles["Heading3"].keepWithNext = 6, 4, True
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontName=base, fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="Missing", parent=styles["BodyText"], fontName=bold, textColor=colors.HexColor("#8a4b00"), backColor=colors.HexColor("#fff7df"), borderPadding=5, spaceAfter=5))
    styles.add(ParagraphStyle(name="Caption", parent=styles["BodyText"], fontName=base, fontSize=8, textColor=colors.HexColor("#475569"), alignment=TA_CENTER))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    evidence_dir = ROOT / "evidence"
    screenshot_files = sorted(evidence_dir.glob("*.png")) if evidence_dir.exists() else []
    if screenshot_files:
        manifest_note = (f"The report includes the capture appendices and an index of {len(screenshot_files)} marked screenshots mapped to Experiments 1–13. "
                        "Caveats: the forced-TCP console timed out despite successful TCP exchanges in the capture, and the second fallback response is absent before capture end. "
                        "This report does not claim every rubric item is satisfied; review the noted evidence gaps before submission.")
    else:
        manifest_note = "No marked Wireshark screenshots were supplied. Add screenshots with the exact answering field/value visibly marked."
    doc = SimpleDocTemplate(str(OUT), pagesize=A4, rightMargin=19*mm, leftMargin=19*mm,
                            topMargin=17*mm, bottomMargin=17*mm, title=TITLE,
                            author="25120355, 25120362, 25120341")
    story = [Paragraph(TITLE, ParagraphStyle("TitleCustom", parent=styles["Title"], fontName=bold, fontSize=22, leading=27, alignment=TA_CENTER, textColor=colors.HexColor("#17365d"))),
        Spacer(1, 4*mm), Paragraph("Computer Networking · HK1 / 2026–2027", styles["BodyText"]),
        Paragraph("Students: 25120355 · 25120362 · 25120341", styles["BodyText"]), Spacer(1, 4*mm),
        Paragraph("Evidence and submission note: " + esc(manifest_note), styles["Missing"]),
        Paragraph("Capture summary", styles["Heading1"])]
    story.append(Paragraph("DNS: Package/dns_udp_tcp.pcapng; traceroute: Package/traceroute.pcapng; SMTP: smtp-2026.pcapng (provided). Measured results and exact packet references are reported in the three parts below; the raw analyzer JSON is a working aid, not the basis for unreviewed conclusions.", styles["BodyText"]))
    story.append(Paragraph("Console logs", styles["Heading1"]))
    logs_dir = ROOT / "logs"
    logs = sorted(logs_dir.glob("*.txt")) if logs_dir.exists() else []
    if logs:
        for log in logs:
            story.append(Paragraph(esc(log.name), styles["Heading3"]))
            content = log.read_text(encoding="utf-8", errors="replace")[:16000]
            for line in content.splitlines():
                story.append(Paragraph(esc(line) if line.strip() else "&nbsp;", styles["Small"]))
    else:
        story.append(Paragraph("No logs/*.txt console transcripts found.", styles["Missing"]))
    story.append(Paragraph("Marked packet screenshots", styles["Heading1"]))
    if not screenshot_files:
        story.append(Paragraph("No marked Wireshark screenshots were supplied. Add the screenshots with the specific answering field/value highlighted, circled, or boxed.", styles["Missing"]))
    else:
        story.extend(evidence_flowables(styles))
    docx_docs = ROOT / "docs"
    for part_title, filename in (("Part 1 — DNS", "part1-dns.md"),("Part 2 — SMTP", "part2-smtp.md"),("Part 3 — Traceroute", "part3-traceroute.md")):
        story.append(PageBreak())
        story.append(Paragraph(part_title, styles["Heading1"]))
        path = docx_docs / filename
        if path.exists():
            story.extend(markdown_flowables(path.read_text(encoding="utf-8", errors="replace"), styles))
        else:
            story.append(Paragraph(f"{filename} not provided. Experiment results and write-up are unavailable.", styles["Missing"]))
    def footer(canvas, document):
        canvas.saveState(); canvas.setFont(base, 8); canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(19*mm, 9*mm, "Computer Networking · Evidence report")
        canvas.drawRightString(A4[0]-19*mm, 9*mm, f"{document.page}")
        canvas.restoreState()
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return OUT


if __name__ == "__main__":
    try:
        print(build())
    except Exception as exc:
        print(f"PDF build failed: {exc}", file=sys.stderr)
        raise
