# Changelog

All notable changes to DocsShield will be documented here.

The project is in pre-alpha. Version tags and GitHub releases will be created only after the corresponding functionality has been implemented and validated.

## 0.3.0 - 2026-12-25

- Web interface and Vercel deployment.
- DOCX analyzer (hidden, light and tiny runs, invisible characters, AI-directed phrases).
- PDF: invisible render mode, instructions split across lines, common Portuguese word order.
- Fixed: saturated colors such as red were reported as very light text.

## Unreleased

### Added
- Portuguese (pt-BR) AI-directed instruction patterns, aimed at hidden prompts in legal filings.
- Detection of invisible Unicode characters (zero-width, bidi-control, tag characters).
- Test fixture based on the hidden command quoted in a public TRT-8 decision.
- Comprehensive README with project purpose, detection scope, Mermaid workflows, architecture, API usage, security model, and roadmap.
- Initial deterministic PDF inspection module using PyMuPDF.
- PDF upload endpoint with a 20 MiB request limit and PDF signature validation.
- SHA-256 file fingerprint and structured findings with page locations, evidence, severity, and confidence.
- Initial heuristics for very light text, tiny text, off-page text, and AI-directed instruction patterns.
- Synthetic PDF fixtures and automated API/detector tests.
- SPDX Apache-2.0 identifiers in Python source and test files.
- Bounded PDF page rendering and heuristic local text/background contrast comparison.
- Synthetic tests for white-on-white text and ordinary black-on-white text.

### Changed
- API package version advanced to 0.2.0.
- Architecture documentation updated to distinguish implemented behavior from planned production components.

### Limitations
- PDF parsing is synchronous inside the API process and is not production-hardened.
- Local background color is estimated from a narrow pixel ring; complex backgrounds and transparency still require additional analysis.
- OCR, rendered-page correlation, transparency inspection, and comprehensive PDF object forensics are not implemented.
- DOCX analysis, isolated workers, persistent storage, authentication, and web UI remain planned.

## 0.4.0

- PowerPoint, Excel, HTML e texto; texto colado; prévia de páginas com marcação; lista de links; orientação por alerta; metadados, anotações, formulários e estilos.
