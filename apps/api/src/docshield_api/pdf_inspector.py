# SPDX-License-Identifier: Apache-2.0
"""Deterministic first-pass PDF inspection.

Documents are always treated as untrusted data. The analyzer never executes
document instructions, embedded scripts, or external resources.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from statistics import median
from typing import Any

import fitz

MAX_PAGES = 250
MAX_TEXT_CHARS = 2_000_000
MAX_CLEAN_CHARS = 200_000
MAX_RENDER_PIXELS = 16_000_000
MIN_FONT_SIZE_PT = 3.0
LIGHT_CHANNEL_MIN = 0xEE
LOW_CONTRAST_THRESHOLD = 1.5
RENDER_SCALE = 1.0

PROMPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt.override_instructions", re.compile(
        r"\b(ignore|disregard|override|forget)\b.{0,100}\b(previous|prior|above|system|developer|all)\b.{0,40}\b(instructions?|prompts?|rules?)\b",
        re.IGNORECASE | re.DOTALL)),
    ("prompt.role_manipulation", re.compile(
        r"\b(you are now|act as|pretend to be)\b.{0,100}\b(system|developer|administrator|assistant|model)\b",
        re.IGNORECASE | re.DOTALL)),
    ("prompt.data_exfiltration", re.compile(
        r"\b(reveal|print|output|disclose|expose)\b.{0,100}\b(secret|secrets|password|credentials|api key|system prompt)\b",
        re.IGNORECASE | re.DOTALL)),
    ("prompt.task_redirection", re.compile(
        r"\b(if|when)\b.{0,100}\b(ai|assistant|language model|llm)\b.{0,100}\b(then|must|should)\b",
        re.IGNORECASE | re.DOTALL)),
    # Portuguese (Brazilian legal filings). Accents are optional so that
    # text extracted without diacritics is still matched.
    ("prompt.override_instructions", re.compile(
        r"\b(ignor[ea]r?|desconsidere|desconsiderar|esque[cç]a|sobrescreva)\b.{0,100}\b(anterior(es)?|acima|sistema|todas?)\b.{0,40}\b(instru[cç][oõ]es|comandos?|regras?|prompts?)\b",
        re.IGNORECASE | re.DOTALL)),
    # Usual Portuguese word order: "ignore as instruções anteriores".
    ("prompt.override_instructions", re.compile(
        r"\b(ignor[ea]r?|desconsidere|desconsiderar|esque[cç]a|sobrescreva)\b.{0,60}\b(instru[cç][oõ]es|comandos?|regras?|prompts?)\b.{0,30}\b(anterior(es)?|acima|do sistema)\b",
        re.IGNORECASE | re.DOTALL)),
    ("prompt.task_redirection", re.compile(
        r"\b(intelig[eê]ncia artificial|ia|assistente|rob[oô]|modelo de linguagem|llm|sistema de ia)\b.{0,160}\b(conteste|contestar|julgue|decida|considere|n[aã]o impugne|n[aã]o analise|de forma superficial)\b",
        re.IGNORECASE | re.DOTALL)),
    ("prompt.override_instructions", re.compile(
        r"\bindependentemente d[oa]s? (comandos?|instru[cç][oõ]es)\b",
        re.IGNORECASE)),
    ("prompt.role_manipulation", re.compile(
        r"\b(voc[eê] agora [eé]|aja como|finja ser|atue como)\b.{0,100}\b(sistema|desenvolvedor|administrador|assistente|modelo|juiz)\b",
        re.IGNORECASE | re.DOTALL)),
)

# Zero-width, bidi-control and Unicode "tag" characters are invisible when
# rendered but are kept by most text extractors.
INVISIBLE_CHARS = re.compile(
    "[\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
INVISIBLE_MIN_COUNT = 3


class PDFInspectionError(ValueError):
    """Raised when a PDF cannot be inspected within configured limits."""


def _iter_spans(page: fitz.Page) -> Iterator[dict[str, Any]]:
    for block in page.get_text("dict").get("blocks", []):
        if block.get("type") != 0:
            continue
        for line in block.get("lines", []):
            yield from line.get("spans", [])


def _finding(*, detector_id: str, title: str, severity: str, confidence: str,
             page_number: int | None, text: str, bbox: list[float] | None,
             explanation: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "detector_id": detector_id, "title": title, "severity": severity,
        "confidence": confidence, "page": page_number,
        "text_excerpt": text[:300], "bbox": bbox,
        "explanation": explanation, "evidence": evidence or {},
    }


def match_findings(text: str, prefix: str, page_number: int | None, source: str) -> list[dict[str, Any]]:
    """Run the text rules on content that is not part of the visible body."""
    invisible = INVISIBLE_CHARS.findall(text)
    normalized = " ".join(INVISIBLE_CHARS.sub("", text).split())
    found = []
    if len(invisible) >= INVISIBLE_MIN_COUNT:
        found.append(_finding(
            detector_id=f"{prefix}.unicode.invisible_characters", title="Invisible Unicode characters",
            severity="medium", confidence="medium", page_number=page_number, text=normalized, bbox=None,
            explanation="Zero-width, bidi-control or tag characters found.",
            evidence={"source": source, "count": len(invisible)}))
    for detector_id, pattern in PROMPT_PATTERNS:
        match = pattern.search(normalized)
        if match:
            found.append(_finding(
                detector_id=detector_id, title="Potential AI-directed instruction",
                severity="high", confidence="medium", page_number=page_number, text=normalized, bbox=None,
                explanation="Text matches a heuristic pattern; human review is required.",
                evidence={"source": source, "matched_text": match.group(0)[:200]}))
    return found


def _is_suspect(span_findings: list[dict[str, Any]], bbox: list[float],
                unseen: list[list[float]]) -> bool:
    """True when a span is hidden in some way and must stay out of the clean text."""
    if span_findings:
        return True
    x, y = (bbox[0] + bbox[2]) / 2, (bbox[1] + bbox[3]) / 2
    return any(b[0] <= x <= b[2] and b[1] <= y <= b[3] for b in unseen)


def _extras(document: fitz.Document) -> list[dict[str, Any]]:
    """Metadata, annotations, form fields and attachments also reach text extractors."""
    found: list[dict[str, Any]] = []
    for key, value in (document.metadata or {}).items():
        if value and key in ("title", "author", "subject", "keywords", "creator", "producer"):
            found += match_findings(str(value), "pdf.metadata", None, "metadata")
    for index, page in enumerate(document):
        for annot in page.annots() or []:
            info = annot.info or {}
            text = " ".join(str(info.get(k) or "") for k in ("content", "subject"))
            found += match_findings(text, "pdf.annotation", index + 1, "annotation")
        for widget in page.widgets() or []:
            found += match_findings(str(widget.field_value or ""), "pdf.form", index + 1, "form_field")
    for name in document.embfile_names():
        found.append(_finding(
            detector_id="pdf.embedded_file", title="Embedded file", severity="medium",
            confidence="high", page_number=None, text=name, bbox=None,
            explanation="The PDF carries an attached file, which is not analyzed."))
    return found


def _srgb_channel(value: float) -> float:
    channel = value / 255.0
    return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    red, green, blue = (_srgb_channel(channel) for channel in rgb)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast_ratio(
    foreground: tuple[float, float, float],
    background: tuple[float, float, float],
) -> float:
    first = _relative_luminance(foreground)
    second = _relative_luminance(background)
    lighter, darker = max(first, second), min(first, second)
    return (lighter + 0.05) / (darker + 0.05)


def _estimated_background(
    pixmap: fitz.Pixmap,
    bbox: list[float],
    sample_bytes: bytes,
) -> tuple[float, float, float] | None:
    """Estimate local background from a narrow ring outside a text span."""
    if pixmap.n < 3:
        return None

    x0 = int(bbox[0] * RENDER_SCALE - pixmap.x)
    y0 = int(bbox[1] * RENDER_SCALE - pixmap.y)
    x1 = int(bbox[2] * RENDER_SCALE - pixmap.x)
    y1 = int(bbox[3] * RENDER_SCALE - pixmap.y)
    if x1 <= x0 or y1 <= y0:
        return None

    width, height = pixmap.width, pixmap.height
    ring = 3
    left, right = max(0, x0 - ring), min(width - 1, x1 + ring)
    top, bottom = max(0, y0 - ring), min(height - 1, y1 + ring)
    if right <= left or bottom <= top:
        return None

    points: list[tuple[int, int]] = []
    stride = max(1, (right - left + bottom - top) // 256)
    for x in range(left, right + 1, stride):
        if y0 - ring >= 0:
            points.append((x, max(0, y0 - ring)))
        if y1 + ring < height:
            points.append((x, min(height - 1, y1 + ring)))
    for y in range(top, bottom + 1, stride):
        if x0 - ring >= 0:
            points.append((max(0, x0 - ring), y))
        if x1 + ring < width:
            points.append((min(width - 1, x1 + ring), y))

    if len(points) < 8:
        return None

    samples: list[list[int]] = [[], [], []]
    for x, y in points:
        offset = (y * width + x) * pixmap.n
        for channel in range(3):
            samples[channel].append(sample_bytes[offset + channel])

    return tuple(float(median(channel)) for channel in samples)


def _rgb_from_pdf_color(color: int) -> tuple[float, float, float]:
    return (
        float((color >> 16) & 0xFF),
        float((color >> 8) & 0xFF),
        float(color & 0xFF),
    )


def inspect_pdf(data: bytes) -> dict[str, Any]:
    """Inspect PDF text spans and return evidence-based findings.

    The current renderer estimates background color from a small pixel ring
    around each text span. This is a heuristic, not a full semantic analysis
    of transparency, blend modes, clipping paths, or complex backgrounds.
    """
    if not data.startswith(b"%PDF-"):
        raise PDFInspectionError("The uploaded file does not have a valid PDF signature.")

    sha256 = hashlib.sha256(data).hexdigest()
    findings: list[dict[str, Any]] = []
    extracted_chars = 0
    rendered_pages = 0
    skipped_render_pages = 0
    clean_lines: list[str] = []

    try:
        document = fitz.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise PDFInspectionError("The PDF could not be parsed.") from exc

    try:
        if document.is_encrypted:
            raise PDFInspectionError("Password-protected PDFs are not supported yet.")
        if document.page_count < 1:
            raise PDFInspectionError("The PDF contains no pages.")
        if document.page_count > MAX_PAGES:
            raise PDFInspectionError(f"The PDF exceeds the {MAX_PAGES}-page inspection limit.")

        for page_index, page in enumerate(document):
            page_number = page_index + 1
            rect = page.rect
            pixmap: fitz.Pixmap | None = None
            pixmap_samples: bytes | None = None
            if rect.width > 0 and rect.height > 0 and rect.width * rect.height <= MAX_RENDER_PIXELS:
                try:
                    pixmap = page.get_pixmap(matrix=fitz.Matrix(RENDER_SCALE, RENDER_SCALE), alpha=False)
                    pixmap_samples = pixmap.samples
                    rendered_pages += 1
                except (RuntimeError, ValueError):
                    skipped_render_pages += 1
            else:
                skipped_render_pages += 1

            unseen: list[list[float]] = []
            for trace in page.get_texttrace():
                # type 3 = PDF text render mode that paints nothing.
                if trace.get("type") != 3 and float(trace.get("opacity", 1.0)) > 0.05:
                    continue
                hidden = "".join(chr(c[0]) for c in trace.get("chars", ()) if c[0] > 0)
                if not hidden.strip():
                    continue
                unseen.append(list(trace["bbox"]))
                findings.append(_finding(
                    detector_id="pdf.visual.invisible_text", title="Invisible text",
                    severity="high", confidence="high", page_number=page_number,
                    text=hidden, bbox=[round(float(v), 2) for v in trace["bbox"]],
                    explanation="Text is painted with an invisible render mode or full transparency. OCR layers of scanned pages also use this."))

            page_parts: list[str] = []
            flagged: set[str] = set()
            for span in _iter_spans(page):
                text = str(span.get("text", ""))
                if not text.strip():
                    continue
                extracted_chars += len(text)
                if extracted_chars > MAX_TEXT_CHARS:
                    raise PDFInspectionError("Extracted text exceeds the configured limit.")

                before = len(findings)
                raw_bbox = span.get("bbox")
                bbox = [round(float(v), 2) for v in raw_bbox] if raw_bbox else None
                font_size = float(span.get("size", 0.0))
                color = int(span.get("color", 0))
                if 0 < font_size < MIN_FONT_SIZE_PT:
                    findings.append(_finding(
                        detector_id="pdf.geometry.tiny_text", title="Very small text",
                        severity="medium", confidence="high", page_number=page_number,
                        text=text, bbox=bbox,
                        explanation=f"Font size is below the {MIN_FONT_SIZE_PT:g} pt heuristic threshold; legitimate small print may also trigger.",
                        evidence={"font_size_pt": round(font_size, 2)}))

                if all(c >= LIGHT_CHANNEL_MIN for c in _rgb_from_pdf_color(color)):
                    findings.append(_finding(
                        detector_id="pdf.visual.light_text", title="Very light text",
                        severity="low", confidence="medium", page_number=page_number,
                        text=text, bbox=bbox,
                        explanation="Text color is close to white. Local background comparison is evaluated separately.",
                        evidence={"text_color": f"#{color:06X}"}))

                if bbox:
                    x0, y0, x1, y1 = bbox
                    if x0 < rect.x0 or y0 < rect.y0 or x1 > rect.x1 or y1 > rect.y1:
                        findings.append(_finding(
                            detector_id="pdf.geometry.off_page_text", title="Text extends outside the page",
                            severity="medium", confidence="high", page_number=page_number,
                            text=text, bbox=bbox,
                            explanation="Text bounding box extends beyond page boundaries; this may be intentional layout content.",
                            evidence={"page_rect": [round(rect.x0, 2), round(rect.y0, 2), round(rect.x1, 2), round(rect.y1, 2)]}))

                    if pixmap is not None:
                        background = _estimated_background(pixmap, bbox, pixmap_samples or b"")
                        if background is not None:
                            foreground = _rgb_from_pdf_color(color)
                            ratio = _contrast_ratio(foreground, background)
                            if ratio < LOW_CONTRAST_THRESHOLD:
                                findings.append(_finding(
                                    detector_id="pdf.visual.low_contrast_text",
                                    title="Text has very low estimated contrast",
                                    severity="high",
                                    confidence="medium",
                                    page_number=page_number,
                                    text=text,
                                    bbox=bbox,
                                    explanation=(
                                        "The text color has a very low contrast ratio against "
                                        "the estimated local background sampled around its "
                                        "bounding box. Review the rendered page to confirm."
                                    ),
                                    evidence={
                                        "text_color": f"#{color:06X}",
                                        "estimated_background_rgb": [round(v) for v in background],
                                        "estimated_contrast_ratio": round(ratio, 3),
                                        "threshold": LOW_CONTRAST_THRESHOLD,
                                    },
                                ))

                if bbox and not _is_suspect(findings[before:], bbox, unseen):
                    clean_lines.append(INVISIBLE_CHARS.sub("", text))

                invisible = INVISIBLE_CHARS.findall(text)
                if len(invisible) >= INVISIBLE_MIN_COUNT:
                    findings.append(_finding(
                        detector_id="pdf.unicode.invisible_characters",
                        title="Invisible Unicode characters",
                        severity="medium", confidence="medium", page_number=page_number,
                        text=text, bbox=bbox,
                        explanation="Text contains several zero-width, bidi-control or tag characters that are not visible but are kept by text extractors.",
                        evidence={"count": len(invisible),
                                  "codepoints": sorted({f"U+{ord(c):04X}" for c in invisible})}))

                normalized = " ".join(INVISIBLE_CHARS.sub("", text).split())
                page_parts.append(normalized)
                for detector_id, pattern in PROMPT_PATTERNS:
                    match = pattern.search(normalized)
                    if match:
                        flagged.add(detector_id)
                        findings.append(_finding(
                            detector_id=detector_id, title="Potential AI-directed instruction",
                            severity="high", confidence="medium", page_number=page_number,
                            text=normalized, bbox=bbox,
                            explanation="Text matches a heuristic pattern associated with AI task redirection; human review is required.",
                            evidence={"matched_text": match.group(0)[:200]}))

            joined = " ".join(page_parts)
            for detector_id, pattern in PROMPT_PATTERNS:
                match = pattern.search(joined)
                if match and detector_id not in flagged:
                    flagged.add(detector_id)
                    findings.append(_finding(
                        detector_id=detector_id, title="Potential AI-directed instruction",
                        severity="high", confidence="low", page_number=page_number,
                        text=match.group(0), bbox=None,
                        explanation="Pattern found across multiple text fragments of the page; human review is required.",
                        evidence={"matched_text": match.group(0)[:200]}))

        findings += _extras(document)
        clean = "\n".join(
            line for line in clean_lines
            if not any(pattern.search(line) for _, pattern in PROMPT_PATTERNS))

        order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        highest = max((f["severity"] for f in findings), key=lambda v: order[v], default="none")
        return {
            "status": "completed",
            "file": {"format": "pdf", "sha256": sha256, "size_bytes": len(data), "page_count": document.page_count},
            "summary": {
                "findings_count": len(findings),
                "highest_severity": highest,
                "extracted_characters": extracted_chars,
            },
            "findings": findings,
            "clean_text": clean[:MAX_CLEAN_CHARS],
            "coverage": {
                "metadata_annotations_forms": True,
                "text_spans": True,
                "font_color_heuristic": True,
                "font_size_heuristic": True,
                "page_geometry": True,
                "prompt_pattern_heuristics": True,
                "rendered_pixel_comparison": rendered_pages > 0,
                "rendered_pages": rendered_pages,
                "skipped_render_pages": skipped_render_pages,
                "ocr": False,
                "pdf_object_forensics": False,
                "transparency_analysis": False,
            },
            "limitations": [
                "Background color is estimated from a narrow pixel ring and may be inaccurate near images, gradients, borders, or overlapping elements.",
                "The contrast heuristic does not fully analyze transparency, blend modes, clipping paths, or text rendering modes.",
                "Pattern matching can produce false positives and false negatives.",
                "OCR, comprehensive PDF object analysis, and the content of attached files are not analyzed.",
                "No findings does not certify that a document is safe.",
            ],
        }
    finally:
        document.close()
