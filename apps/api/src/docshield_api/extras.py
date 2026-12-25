# SPDX-License-Identifier: Apache-2.0
"""Links found in the report and page previews with the suspicious areas marked."""

from __future__ import annotations

import base64
import re
from typing import Any

import fitz

URL = re.compile(r"https?://[^\s<>\"')\]]{4,}", re.IGNORECASE)
MAX_PREVIEW_PAGES = 4
MAX_PREVIEW_SIDE = 900


def links_from(report: dict[str, Any], pdf: bytes | None = None) -> list[str]:
    texts = [report.get("clean_text", "")] + [f["text_excerpt"] for f in report["findings"]]
    found = [url.rstrip(".,;:") for text in texts for url in URL.findall(text)]
    if pdf:
        with fitz.open(stream=pdf, filetype="pdf") as document:
            for page in document:
                found += [link["uri"] for link in page.get_links() if link.get("uri")]
    return list(dict.fromkeys(u[:300] for u in found))[:50]


def previews(pdf: bytes, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Render pages that have located findings and draw a red box on each one."""
    pages: dict[int, list] = {}
    for finding in findings:
        if finding["page"] and finding["bbox"]:
            pages.setdefault(finding["page"], []).append(finding["bbox"])
    images = []
    with fitz.open(stream=pdf, filetype="pdf") as document:
        for number in sorted(pages)[:MAX_PREVIEW_PAGES]:
            page = document[number - 1]
            side = max(page.rect.width, page.rect.height)
            if side <= 0:
                continue
            for box in pages[number][:60]:
                rect = fitz.Rect(box) + (-2, -2, 2, 2)
                if rect.is_empty or rect.is_infinite:
                    continue
                page.draw_rect(rect, color=(0.9, 0, 0), fill=(0.9, 0, 0), fill_opacity=0.18, width=1.2)
            scale = min(1.5, MAX_PREVIEW_SIDE / side)
            jpeg = page.get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False).tobytes("jpeg", jpg_quality=70)
            images.append({"page": number, "image": "data:image/jpeg;base64," + base64.b64encode(jpeg).decode()})
    return images
