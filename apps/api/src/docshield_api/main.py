# SPDX-License-Identifier: Apache-2.0
"""FastAPI application for the DocsShield inspection service."""

import io
import zipfile
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, UploadFile, status

from docshield_api.docx_inspector import inspect_docx
from docshield_api.extras import links_from, previews
from docshield_api.more_inspector import inspect_pptx, inspect_text, inspect_xlsx
from docshield_api.pdf_inspector import PDFInspectionError, inspect_pdf

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
TEXT_EXTENSIONS = {"txt", "md", "markdown", "csv", "html", "htm"}

app = FastAPI(
    title="DocsShield API",
    description="Document security inspection API — early development.",
    version="0.4.0",
)


def _inspect(content: bytes, filename: str) -> dict:
    if content.startswith(b"%PDF-") or filename.lower().endswith(".pdf"):
        return inspect_pdf(content)
    if content.startswith(b"PK"):
        try:
            archive = zipfile.ZipFile(io.BytesIO(content))
        except zipfile.BadZipFile as exc:
            raise PDFInspectionError("The file is not a valid Office package.") from exc
        names = archive.namelist()
        if "ppt/presentation.xml" in names:
            return inspect_pptx(content, archive)
        if "xl/workbook.xml" in names:
            return inspect_xlsx(content, archive)
        return inspect_docx(content)
    if filename.lower().rsplit(".", 1)[-1] in TEXT_EXTENSIONS:
        return inspect_text(content, filename)
    return inspect_pdf(content)


@app.get("/health", tags=["operations"])
async def health_check() -> dict[str, str]:
    """Return the API process health status."""
    return {"status": "ok", "service": "docshield-api", "version": "0.4.0"}


@app.post("/v1/scans", tags=["scans"])
@app.post("/v1/scans/pdf", tags=["scans"], status_code=status.HTTP_200_OK)
async def scan_pdf(file: Annotated[UploadFile, File()]) -> dict:
    """Inspect a PDF, Office, HTML or text file with deterministic analyzers.

    This synchronous endpoint is for development only. Production deployments
    must move parsing to isolated workers with strict resource limits.
    """
    chunks: list[bytes] = []
    total_size = 0
    while chunk := await file.read(1024 * 1024):
        total_size += len(chunk)
        if total_size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="The uploaded file exceeds the 20 MiB limit.",
            )
        chunks.append(chunk)

    content = b"".join(chunks)
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The uploaded file is empty.",
        )

    try:
        report = _inspect(content, file.filename or "")
    except PDFInspectionError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()
    is_pdf = report["file"]["format"] == "pdf"
    report["links"] = links_from(report, content if is_pdf else None)
    report["previews"] = previews(content, report["findings"]) if is_pdf else []
    return report
