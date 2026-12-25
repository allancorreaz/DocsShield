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
    PROMPT_PATTERNS,
    PDFInspectionError,
    _finding,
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


def _run_findings(run: ElementTree.Element, text: str, part: str) -> list[dict[str, Any]]:
    props = run.find(f"{W}rPr")
    if props is None:
        return []
    found = []

    def add(detector_id: str, title: str, severity: str, explanation: str) -> None:
        found.append(_finding(
            detector_id=detector_id, title=title, severity=severity, confidence="high",
            page_number=None, text=text, bbox=None, explanation=explanation,
            evidence={"part": part}))

    vanish = props.find(f"{W}vanish")
    if vanish is not None and not _off(vanish):
        add("docx.hidden_text", "Hidden text", "high", "Run is marked as hidden in Word.")
    color = props.find(f"{W}color")
    shaded = props.find(f"{W}shd") is not None or props.find(f"{W}highlight") is not None
    if color is not None and not shaded and _is_light(color.get(f"{W}val")):
        add("docx.visual.light_text", "Very light text", "medium", "Text color is close to white.")
    size = props.find(f"{W}sz")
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
    extracted = 0
    for part in sorted(n for n in names if TEXT_PARTS.match(n)):
        raw = archive.read(part)
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            raise PDFInspectionError("The DOCX contains a forbidden XML declaration.")
        try:
            root = ElementTree.fromstring(raw)
        except ElementTree.ParseError as exc:
            raise PDFInspectionError("The DOCX XML could not be parsed.") from exc

        for paragraph in root.iter(f"{W}p"):
            pieces = []
            for run in paragraph.iter(f"{W}r"):
                text = "".join(
                    t.text or "" for t in run if t.tag in (f"{W}t", f"{W}delText"))
                if not text:
                    continue
                pieces.append(text)
                if text.strip():
                    findings.extend(_run_findings(run, text, part))
            joined = "".join(pieces)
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
        "coverage": {"text_runs": True, "comments_and_revisions": True,
                     "style_inheritance": False, "ocr": False},
        "limitations": [
            "Formatting inherited from styles or themes is not evaluated.",
            "Images, embedded objects and text boxes drawn as pictures are not analyzed.",
            "Pattern matching can produce false positives and false negatives.",
            "No findings does not certify that a document is safe.",
        ],
    }
