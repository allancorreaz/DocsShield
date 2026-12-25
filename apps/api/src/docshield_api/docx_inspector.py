# SPDX-License-Identifier: Apache-2.0
"""Deterministic first-pass DOCX inspection (standard library only)."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any
from xml.etree import ElementTree

from docshield_api.pdf_inspector import (
    INVISIBLE_CHARS,
    INVISIBLE_MIN_COUNT,
    MAX_CLEAN_CHARS,
    PROMPT_PATTERNS,
    PDFInspectionError,
    _finding,
    match_findings,
)

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
MAX_UNCOMPRESSED = 60 * 1024 * 1024
TEXT_PARTS = re.compile(r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$")


def _off(element: ElementTree.Element) -> bool:
    return element.get(f"{W}val") in ("0", "false", "off")


def _is_light(value: str | None) -> bool:
    if not value or not re.fullmatch(r"[0-9A-Fa-f]{6}", value):
        return False
    return all(int(value[i:i + 2], 16) >= 0xEE for i in (0, 2, 4))


PROPS = ("vanish", "color", "sz", "shd", "highlight")
A_DOCPR = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}docPr"


def _props(rpr: ElementTree.Element | None) -> dict[str, ElementTree.Element]:
    if rpr is None:
        return {}
    return {name: node for name in PROPS if (node := rpr.find(f"{W}{name}")) is not None}


def _xml(archive: zipfile.ZipFile, part: str) -> ElementTree.Element:
    raw = archive.read(part)
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise PDFInspectionError("The DOCX contains a forbidden XML declaration.")
    try:
        return ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise PDFInspectionError("The DOCX XML could not be parsed.") from exc


class _Styles:
    """Resolves formatting inherited from document defaults and styles."""

    def __init__(self, root: ElementTree.Element | None) -> None:
        self.styles: dict[str, ElementTree.Element] = {}
        self.defaults: dict[str, ElementTree.Element] = {}
        self.default_paragraph = ""
        if root is None:
            return
        self.defaults = _props(root.find(f"{W}docDefaults/{W}rPrDefault/{W}rPr"))
        for style in root.findall(f"{W}style"):
            self.styles[style.get(f"{W}styleId", "")] = style
            if style.get(f"{W}type") == "paragraph" and style.get(f"{W}default") in ("1", "true"):
                self.default_paragraph = style.get(f"{W}styleId", "")

    def chain(self, style_id: str) -> dict[str, ElementTree.Element]:
        found: list[ElementTree.Element] = []
        seen: set[str] = set()
        while style_id in self.styles and style_id not in seen:
            seen.add(style_id)
            found.append(self.styles[style_id])
            parent = self.styles[style_id].find(f"{W}basedOn")
            style_id = parent.get(f"{W}val", "") if parent is not None else ""
        merged: dict[str, ElementTree.Element] = {}
        for style in reversed(found):
            merged.update(_props(style.find(f"{W}rPr")))
        return merged

    def effective(self, paragraph: ElementTree.Element, run: ElementTree.Element) -> dict:
        p_style = paragraph.find(f"{W}pPr/{W}pStyle")
        r_style = run.find(f"{W}rPr/{W}rStyle")
        merged = dict(self.defaults)
        merged.update(self.chain(p_style.get(f"{W}val", "") if p_style is not None
                                 else self.default_paragraph))
        if r_style is not None:
            merged.update(self.chain(r_style.get(f"{W}val", "")))
        merged.update(_props(run.find(f"{W}rPr")))
        return merged


def _run_findings(props: dict, text: str, part: str) -> list[dict[str, Any]]:
    found = []

    def add(detector_id: str, title: str, severity: str, explanation: str) -> None:
        found.append(_finding(
            detector_id=detector_id, title=title, severity=severity, confidence="high",
            page_number=None, text=text, bbox=None, explanation=explanation,
            evidence={"part": part}))

    vanish = props.get("vanish")
    if vanish is not None and not _off(vanish):
        add("docx.hidden_text", "Hidden text", "high", "Text is marked as hidden in Word.")
    color = props.get("color")
    shade = props.get("shd")
    shaded = "highlight" in props or (
        shade is not None and shade.get(f"{W}fill", "auto") not in ("auto", "FFFFFF"))
    if color is not None and not shaded and _is_light(color.get(f"{W}val")):
        add("docx.visual.light_text", "Very light text", "medium", "Text color is close to white.")
    size = props.get("sz")
    if size is not None:
        value = size.get(f"{W}val", "")
        if value.isdigit() and int(value) < 6:
            add("docx.geometry.tiny_text", "Very small text", "medium", "Font size below 3 pt.")
    return found


def inspect_docx(data: bytes) -> dict[str, Any]:
    """Inspect DOCX runs, comments and tracked changes."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
    except zipfile.BadZipFile as exc:
        raise PDFInspectionError("The file is not a valid DOCX package.") from exc
    if "word/document.xml" not in names:
        raise PDFInspectionError("Only PDF and DOCX files are supported.")
    if sum(info.file_size for info in archive.infolist()) > MAX_UNCOMPRESSED:
        raise PDFInspectionError("The DOCX expands beyond the inspection limit.")

    findings: list[dict[str, Any]] = []
    clean: list[str] = []
    extracted = 0
    styles = _Styles(_xml(archive, "word/styles.xml") if "word/styles.xml" in names else None)
    for part in ("docProps/core.xml", "docProps/custom.xml"):
        if part in names:
            for node in _xml(archive, part).iter():
                if node.text and node.text.strip():
                    findings += match_findings(node.text, "docx.metadata", None, "metadata")
    for part in sorted(n for n in names if TEXT_PARTS.match(n)):
        root = _xml(archive, part)
        for drawing in root.iter(A_DOCPR):
            alt = f"{drawing.get('title', '')} {drawing.get('descr', '')}"
            findings += match_findings(alt, "docx.alt_text", None, "image_alt_text")

        for paragraph in root.iter(f"{W}p"):
            pieces = []
            visible = []
            for run in paragraph.iter(f"{W}r"):
                text = "".join(
                    t.text or "" for t in run if t.tag in (f"{W}t", f"{W}delText"))
                if not text:
                    continue
                pieces.append(text)
                hidden = _run_findings(styles.effective(paragraph, run), text, part) if text.strip() else []
                findings.extend(hidden)
                if not hidden and run.find(f"{W}delText") is None:
                    visible.append(text)
            joined = "".join(pieces)
            line = INVISIBLE_CHARS.sub("", "".join(visible))
            if (part == "word/document.xml" and line.strip()
                    and not any(pattern.search(line) for _, pattern in PROMPT_PATTERNS)):
                clean.append(line)
            extracted += len(joined)
            invisible = INVISIBLE_CHARS.findall(joined)
            if len(invisible) >= INVISIBLE_MIN_COUNT:
                findings.append(_finding(
                    detector_id="docx.unicode.invisible_characters",
                    title="Invisible Unicode characters", severity="medium",
                    confidence="medium", page_number=None, text=joined, bbox=None,
                    explanation="Zero-width, bidi-control or tag characters found.",
                    evidence={"part": part, "count": len(invisible)}))
            normalized = " ".join(INVISIBLE_CHARS.sub("", joined).split())
            for detector_id, pattern in PROMPT_PATTERNS:
                match = pattern.search(normalized)
                if match:
                    findings.append(_finding(
                        detector_id=detector_id, title="Potential AI-directed instruction",
                        severity="high", confidence="medium", page_number=None,
                        text=normalized, bbox=None,
                        explanation="Text matches a heuristic pattern; human review is required.",
                        evidence={"part": part, "matched_text": match.group(0)[:200]}))

    order = {"high": 3, "medium": 2, "low": 1}
    highest = max((f["severity"] for f in findings), key=lambda v: order[v], default="none")
    return {
        "status": "completed",
        "file": {"format": "docx", "sha256": hashlib.sha256(data).hexdigest(),
                 "size_bytes": len(data), "page_count": None},
        "summary": {"findings_count": len(findings), "highest_severity": highest,
                    "extracted_characters": extracted},
        "findings": findings,
        "clean_text": "\n".join(clean)[:MAX_CLEAN_CHARS],
        "coverage": {"text_runs": True, "comments_and_revisions": True,
                     "style_inheritance": True, "metadata_and_alt_text": True, "ocr": False},
        "limitations": [
            "Theme colors and table styles are not evaluated.",
            "Images, embedded objects and text boxes drawn as pictures are not analyzed.",
            "Pattern matching can produce false positives and false negatives.",
            "No findings does not certify that a document is safe.",
        ],
    }
