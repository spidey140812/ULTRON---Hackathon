import io
import time
from xml.sax.saxutils import escape

from docx import Document
from pptx import Presentation
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from security import redact


def sections(r: dict):
    """(heading, lines) pairs shared by every export format."""
    if r.get("kind") == "document":
        out, head, lines = [], "Summary", []
        for line in r["text"].splitlines():
            if line.startswith("#"):
                if lines:
                    out.append((head, lines))
                head, lines = line.lstrip("# "), []
            elif line.strip():
                lines.append(line)
        return out + [(head, lines)]
    out = [("Assessment", [f"Date: {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['created']))}",
                           f"Scope: {r['scope']}", f"Tools used: {'; '.join(r['tools'])}",
                           f"Limitations: {r['limitations']}"])]
    if not r["findings"]:
        out.append(("Findings", ["No findings from the checks listed above. This is not proof of security."]))
    for f in r["findings"]:
        out.append((f"[{f['severity'].upper()}] {f['title']}", [
            f"Location: {f['location'] or '-'}", f"Evidence: {f['evidence']}", f"Potential impact: {f['impact']}",
            f"Remediation: {f['remediation']}", f"Confidence: {f['confidence']}", f"Verification status: {f['status']}"]))
    return out


def export(r: dict, fmt: str) -> bytes:
    title, buf = r["title"], io.BytesIO()
    body = [(redact(h), [redact(x) for x in ls]) for h, ls in sections(r)]
    if fmt == "pdf":
        s = getSampleStyleSheet()
        story = [Paragraph(escape(title), s["Title"])]
        for h, lines in body:
            story.append(Paragraph(escape(h), s["Heading2"]))
            story += [Paragraph(escape(x).replace("\n", "<br/>"), s["BodyText"]) for x in lines]
            story.append(Spacer(1, 8))
        SimpleDocTemplate(buf, title=title).build(story)
    elif fmt == "docx":
        d = Document()
        d.add_heading(_xml(title), 0)
        for h, lines in body:
            d.add_heading(_xml(h), 2)
            for x in lines:
                d.add_paragraph(_xml(x))
        d.save(buf)
    elif fmt == "pptx":
        p = Presentation()
        first = p.slides.add_slide(p.slide_layouts[0])
        first.shapes.title.text = _xml(title)
        for h, lines in body:
            for i in range(0, max(len(lines), 1), 5):
                slide = p.slides.add_slide(p.slide_layouts[1])
                slide.shapes.title.text = _xml(h)[:90]
                slide.placeholders[1].text = _xml("\n".join(x[:220] for x in lines[i:i + 5]))
        p.save(buf)
    else:
        raise ValueError("Format must be pdf, docx or pptx")
    return buf.getvalue()


def _xml(text: str) -> str:
    return "".join(c for c in text if c in "\n\t" or ord(c) >= 32)
