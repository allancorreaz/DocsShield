# SPDX-License-Identifier: Apache-2.0
"""PowerPoint, Excel, HTML and plain-text inspection (standard library only)."""

from __future__ import annotations

import hashlib
import re
import zipfile
from html.parser import HTMLParser
from typing import Any

from docshield_api.docx_inspector import MAX_UNCOMPRESSED, _is_light, _xml
from docshield_api.pdf_inspector import (
    INVISIBLE_CHARS,
    MAX_CLEAN_CHARS,
    PDFInspectionError,
    _finding,
    match_findings,
)

A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
HIDING_CSS = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|font-size\s*:\s*0(?![.\d])"
    r"|(?<![-\w])color\s*:\s*(?:white\b|#fff\b|#ffffff\b|transparent\b)|text-indent\s*:\s*-\d{3,}"
    r"|(?:left|top)\s*:\s*-\d{4,}", re.IGNORECASE)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


def _hidden(findings: list, detector: str, title: str, text: str, source: str, page: int | None = None,
            severity: str = "high") -> None:
    findings.append(_finding(
        detector_id=detector, title=title, severity=severity, confidence="high", page_number=page,
        text=" ".join(text.split()), bbox=None, explanation="Content is not visible to a reader.",
        evidence={"source": source}))


def _body(findings: list, clean: list, text: str, prefix: str, page: int | None, source: str) -> None:
    """Visible text: run the rules and keep only the lines that pass them."""
    found = match_findings(text, prefix, page, source)
    findings += found
    if not any(f["severity"] == "high" for f in found):
        line = INVISIBLE_CHARS.sub("", text).strip()
        if line:
            clean.append(line)


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.comments: list[str] = []
        self.meta: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = {k: v or "" for k, v in attrs}
        if tag == "meta" and values.get("content"):
            self.meta.append(values["content"])
        for name in ("alt", "title", "aria-label"):
            if values.get(name):
                self.meta.append(values[name])
        if tag in VOID:
            return
        hidden = (bool(self.stack) and self.stack[-1][1]) or "hidden" in values or tag in (
            "template", "noscript") or bool(HIDING_CSS.search(values.get("style", "")))
        self.stack.append((tag, hidden))

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if not data.strip() or (self.stack and self.stack[-1][0] in ("script", "style")):
            return
        (self.hidden if self.stack and self.stack[-1][1] else self.visible).append(data.strip())

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


def _result(data: bytes, kind: str, findings: list, clean: list, chars: int, limits: list) -> dict[str, Any]:
    order = {"high": 3, "medium": 2, "low": 1}
    return {
        "status": "completed",
        "file": {"format": kind, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                 "page_count": None},
        "summary": {"findings_count": len(findings), "extracted_characters": chars,
                    "highest_severity": max((f["severity"] for f in findings), key=lambda v: order[v],
                                            default="none")},
        "findings": findings,
        "clean_text": "\n".join(clean)[:MAX_CLEAN_CHARS],
        "coverage": {"ocr": False},
        "limitations": limits + ["Pattern matching can produce false positives and false negatives.",
                                 "No findings does not certify that a document is safe."],
    }


def inspect_text(data: bytes, filename: str) -> dict[str, Any]:
    """Inspect TXT, Markdown, CSV or HTML."""
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise PDFInspectionError("Unsupported binary file.")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
    findings: list[dict[str, Any]] = []
    clean: list[str] = []
    extension = filename.lower().rsplit(".", 1)[-1]
    if extension in ("html", "htm"):
        parser = _Html()
        parser.feed(text)
        parser.close()
        for piece in parser.hidden:
            _hidden(findings, "html.hidden_text", "Hidden text", piece, "hidden_element")
            findings += match_findings(piece, "html.hidden", None, "hidden_element")
        for piece in parser.comments:
            findings += match_findings(piece, "html.comment", None, "comment")
        for piece in parser.meta:
            findings += match_findings(piece, "html.metadata", None, "metadata")
        for piece in parser.visible:
            _body(findings, clean, piece, "html", None, "visible_text")
        return _result(data, "html", findings, clean, len(text),
                       ["Styles defined in CSS files or <style> blocks are not evaluated."])
    if extension in ("md", "markdown"):
        for comment in re.findall(r"<!--(.*?)-->", text, re.DOTALL):
            if comment.strip():
                _hidden(findings, "markdown.hidden_text", "Hidden comment", comment, "comment", severity="medium")
                findings += match_findings(comment, "markdown.comment", None, "comment")
        text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    for line in text.splitlines():
        if line.strip():
            _body(findings, clean, line, "text", None, "visible_text")
    return _result(data, "text", findings, clean, len(text), ["Only the characters of the file are analyzed."])


def _open(archive: zipfile.ZipFile) -> None:
    if sum(info.file_size for info in archive.infolist()) > MAX_UNCOMPRESSED:
        raise PDFInspectionError("The file expands beyond the inspection limit.")


def _number(name: str) -> int:
    return int(re.search(r"(\d+)\.xml$", name).group(1))


def _metadata(archive: zipfile.ZipFile, findings: list, prefix: str) -> None:
    for part in ("docProps/core.xml", "docProps/custom.xml"):
        if part in archive.namelist():
            for node in _xml(archive, part).iter():
                if node.text and node.text.strip():
                    findings += match_findings(node.text, f"{prefix}.metadata", None, "metadata")


def inspect_pptx(data: bytes, archive: zipfile.ZipFile) -> dict[str, Any]:
    """Slides, speaker notes, hidden slides, tiny or white text and alt text."""
    _open(archive)
    findings: list[dict[str, Any]] = []
    clean: list[str] = []
    chars = 0
    names = archive.namelist()
    _metadata(archive, findings, "pptx")
    for part in sorted((n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n)), key=_number):
        root, page = _xml(archive, part), _number(part)
        hidden_slide = root.get("show") in ("0", "false")
        for node in root.iter(f"{P}cNvPr"):
            findings += match_findings(f"{node.get('title', '')} {node.get('descr', '')}",
                                       "pptx.alt_text", page, "image_alt_text")
        for paragraph in root.iter(f"{A}p"):
            visible = []
            for run in paragraph.iter(f"{A}r"):
                text = "".join(t.text or "" for t in run.iter(f"{A}t"))
                chars += len(text)
                if not text.strip():
                    continue
                props = run.find(f"{A}rPr")
                size = int(props.get("sz", "0")) if props is not None else 0
                color = props.find(f"{A}solidFill/{A}srgbClr") if props is not None else None
                if hidden_slide:
                    _hidden(findings, "pptx.hidden_text", "Text on a hidden slide", text, "hidden_slide", page)
                elif 0 < size < 300:
                    _hidden(findings, "pptx.geometry.tiny_text", "Very small text", text, "slide", page, "medium")
                elif color is not None and _is_light(color.get("val")):
                    _hidden(findings, "pptx.visual.light_text", "Very light text", text, "slide", page, "medium")
                else:
                    visible.append(text)
                    continue
                findings += match_findings(text, "pptx.hidden", page, "slide")
            if visible:
                _body(findings, clean, "".join(visible), "pptx", page, "slide")
    for part in (n for n in names if re.match(r"ppt/(notesSlides/notesSlide|comments/\w*comment\w*)\d*.*\.xml$", n)):
        root = _xml(archive, part)
        text = " ".join(t.strip() for t in root.itertext() if t.strip())
        chars += len(text)
        findings += match_findings(text, "pptx.notes", None, "speaker_notes")
    return _result(data, "pptx", findings, clean, chars,
                   ["Light text on a dark slide background may be flagged even when readable."])


def inspect_xlsx(data: bytes, archive: zipfile.ZipFile) -> dict[str, Any]:
    """Cells, hidden sheets, rows and columns, and comments."""
    _open(archive)
    findings: list[dict[str, Any]] = []
    clean: list[str] = []
    chars = 0
    names = archive.namelist()
    _metadata(archive, findings, "xlsx")
    shared = []
    if "xl/sharedStrings.xml" in names:
        shared = ["".join(t.text or "" for t in si.iter(f"{S}t"))
                  for si in _xml(archive, "xl/sharedStrings.xml").findall(f"{S}si")]
    rels = {}
    if "xl/_rels/workbook.xml.rels" in names:
        rels = {r.get("Id"): r.get("Target", "").lstrip("/") for r in _xml(archive, "xl/_rels/workbook.xml.rels")}
    rid = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
    for sheet in _xml(archive, "xl/workbook.xml").iter(f"{S}sheet"):
        target = rels.get(sheet.get(rid), "")
        part = target if target.startswith("xl/") else f"xl/{target}"
        if part not in names:
            continue
        sheet_hidden = sheet.get("state") in ("hidden", "veryHidden")
        if sheet_hidden:
            _hidden(findings, "xlsx.hidden_text", "Hidden sheet", sheet.get("name", ""), "hidden_sheet",
                    severity="medium")
        root = _xml(archive, part)
        columns = [(int(c.get("min", "0")), int(c.get("max", "0"))) for c in root.iter(f"{S}col")
                   if c.get("hidden") in ("1", "true")]
        for row in root.iter(f"{S}row"):
            for cell in row.findall(f"{S}c"):
                kind, value = cell.get("t"), cell.findtext(f"{S}v") or ""
                if kind == "s" and value.isdigit() and int(value) < len(shared):
                    value = shared[int(value)]
                elif kind == "inlineStr":
                    value = "".join(t.text or "" for t in cell.iter(f"{S}t"))
                elif kind != "str":
                    continue
                if not value.strip():
                    continue
                chars += len(value)
                letters = re.match(r"[A-Z]*", cell.get("r", "")).group(0)
                number = 0
                for letter in letters:
                    number = number * 26 + ord(letter) - 64
                label = f"{sheet.get('name')}!{cell.get('r')}: {value}"
                if sheet_hidden or row.get("hidden") in ("1", "true") or any(a <= number <= b for a, b in columns):
                    _hidden(findings, "xlsx.hidden_text", "Text in a hidden sheet, row or column", label,
                            "hidden_cell")
                    findings += match_findings(value, "xlsx.hidden", None, "hidden_cell")
                else:
                    _body(findings, clean, value, "xlsx", None, "cell")
    for part in (n for n in names if re.match(r"xl/comments\d*\.xml$", n)):
        for comment in _xml(archive, part).iter(f"{S}comment"):
            text = "".join(t.text or "" for t in comment.iter(f"{S}t"))
            findings += match_findings(text, "xlsx.comment", None, "comment")
    return _result(data, "xlsx", findings, clean, chars,
                   ["Cell formatting such as white font and number formats that hide values is not evaluated."])
