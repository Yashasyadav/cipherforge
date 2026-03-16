"""Text extraction stage for the CipherForge AI pipeline.

Architecture notes:
- This module normalizes supported files into plain text before NLP analysis.
- The public `extract_text()` function returns a simple string for callers.
- The `TextExtractor` class keeps metadata and warnings available for the
  internal pipeline without forcing that complexity on every caller.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable

from docx import Document
from pdfminer.high_level import extract_text as pdf_extract_text


MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024
SUPPORTED_EXTENSIONS = {".txt", ".pdf", ".docx"}
TEXT_ENCODINGS = ("utf-8", "utf-8-sig", "utf-16", "latin-1")


@dataclass
class ExtractionResult:
    """Normalized output for one extracted file."""

    path: str
    extension: str
    text: str
    success: bool
    extractor: str
    warnings: list[str] = field(default_factory=list)

    @property
    def char_count(self) -> int:
        return len(self.text)


class TextExtractor:
    """Extract readable text from supported files before AI analysis."""

    def __init__(self, *, max_file_size_bytes: int = MAX_FILE_SIZE_BYTES) -> None:
        self.max_file_size_bytes = max_file_size_bytes
        self.handlers: dict[str, Callable[[str], ExtractionResult]] = {
            ".txt": self._extract_txt,
            ".pdf": self._extract_pdf,
            ".docx": self._extract_docx,
        }

    def extract(self, file_path: str) -> ExtractionResult:
        """Extract text and return metadata plus warnings for pipeline use."""

        extension = os.path.splitext(file_path)[1].lower()
        if extension not in SUPPORTED_EXTENSIONS:
            return ExtractionResult(
                path=file_path,
                extension=extension,
                text="",
                success=False,
                extractor="unsupported",
                warnings=["Unsupported file type. Supported formats are txt, pdf, and docx."],
            )

        try:
            self._validate_file(file_path)
        except Exception as exc:
            return ExtractionResult(
                path=file_path,
                extension=extension,
                text="",
                success=False,
                extractor="validator",
                warnings=[str(exc)],
            )

        handler = self.handlers[extension]
        try:
            return handler(file_path)
        except Exception as exc:
            return ExtractionResult(
                path=file_path,
                extension=extension,
                text="",
                success=False,
                extractor=handler.__name__,
                warnings=[f"Text extraction failed: {exc}"],
            )

    def _validate_file(self, file_path: str) -> None:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File does not exist: {file_path}")
        if not os.path.isfile(file_path):
            raise ValueError(f"Path is not a file: {file_path}")
        size = os.path.getsize(file_path)
        if size > self.max_file_size_bytes:
            raise ValueError(f"File exceeds 5MB limit: {file_path}")

    def _extract_txt(self, file_path: str) -> ExtractionResult:
        warnings: list[str] = []
        with open(file_path, "rb") as handle:
            raw_bytes = handle.read(self.max_file_size_bytes)

        text, encoding_used = self._decode_bytes(raw_bytes)
        if encoding_used != TEXT_ENCODINGS[0]:
            warnings.append(f"Decoded text using fallback encoding: {encoding_used}")

        return ExtractionResult(
            path=file_path,
            extension=".txt",
            text=text,
            success=True,
            extractor="txt",
            warnings=warnings,
        )

    def _extract_pdf(self, file_path: str) -> ExtractionResult:
        try:
            text = pdf_extract_text(file_path)[: self.max_file_size_bytes]
        except Exception as exc:
            return ExtractionResult(
                path=file_path,
                extension=".pdf",
                text="",
                success=False,
                extractor="pdf",
                warnings=[f"PDF extraction failed: {exc}"],
            )

        return ExtractionResult(
            path=file_path,
            extension=".pdf",
            text=text,
            success=bool(text),
            extractor="pdf",
            warnings=[] if text else ["PDF contained no extractable text."],
        )

    def _extract_docx(self, file_path: str) -> ExtractionResult:
        try:
            document = Document(file_path)
            paragraphs: list[str] = []
            total_chars = 0
            for paragraph in document.paragraphs:
                line = paragraph.text.strip()
                if not line:
                    continue
                paragraphs.append(line)
                total_chars += len(line)
                if total_chars >= self.max_file_size_bytes:
                    break
            text = "\n".join(paragraphs)
        except Exception as exc:
            return ExtractionResult(
                path=file_path,
                extension=".docx",
                text="",
                success=False,
                extractor="docx",
                warnings=[f"DOCX extraction failed: {exc}"],
            )

        return ExtractionResult(
            path=file_path,
            extension=".docx",
            text=text,
            success=bool(text),
            extractor="docx",
            warnings=[] if text else ["DOCX contained no extractable paragraph text."],
        )

    @staticmethod
    def _decode_bytes(raw_bytes: bytes) -> tuple[str, str]:
        for encoding in TEXT_ENCODINGS:
            try:
                return raw_bytes.decode(encoding), encoding
            except UnicodeDecodeError:
                continue
        return raw_bytes.decode("utf-8", errors="ignore"), "utf-8/ignore"


_DEFAULT_EXTRACTOR: TextExtractor | None = None


def _get_default_extractor() -> TextExtractor:
    global _DEFAULT_EXTRACTOR
    if _DEFAULT_EXTRACTOR is None:
        _DEFAULT_EXTRACTOR = TextExtractor()
    return _DEFAULT_EXTRACTOR


def extract_text(file_path: str) -> str:
    """Return extracted text as a plain string for supported files."""

    return _get_default_extractor().extract(file_path).text


def extract_text_result(file_path: str) -> ExtractionResult:
    """Return the richer extraction object for internal pipeline consumers."""

    return _get_default_extractor().extract(file_path)
