"""Modular AI analysis pipeline for pre-wipe content inspection.

This package uses lazy exports so `python -m cipherforge.ai.<module>` does not
pre-import sibling modules and trigger runpy warnings.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS = {
    "DirectoryScanResult": ("cipherforge.ai.filesystem_scanner", "DirectoryScanResult"),
    "ExtractionResult": ("cipherforge.ai.text_extractor", "ExtractionResult"),
    "FileSystemScanner": ("cipherforge.ai.filesystem_scanner", "FileSystemScanner"),
    "ImageDetection": ("cipherforge.ai.image_scanner", "ImageDetection"),
    "ImageScanResult": ("cipherforge.ai.image_scanner", "ImageScanResult"),
    "ImageScanner": ("cipherforge.ai.image_scanner", "ImageScanner"),
    "RiskContribution": ("cipherforge.ai.risk_evaluator", "RiskContribution"),
    "RiskEvaluation": ("cipherforge.ai.risk_evaluator", "RiskEvaluation"),
    "RiskEvaluator": ("cipherforge.ai.risk_evaluator", "RiskEvaluator"),
    "ScanTarget": ("cipherforge.ai.filesystem_scanner", "ScanTarget"),
    "SensitiveEntity": ("cipherforge.ai.text_classifier", "SensitiveEntity"),
    "TextClassificationResult": ("cipherforge.ai.text_classifier", "TextClassificationResult"),
    "TextClassifier": ("cipherforge.ai.text_classifier", "TextClassifier"),
    "TextExtractor": ("cipherforge.ai.text_extractor", "TextExtractor"),
    "analyze_text": ("cipherforge.ai.text_classifier", "analyze_text"),
    "classify_file": ("cipherforge.ai.text_classifier", "classify_file"),
    "classify_text": ("cipherforge.ai.text_classifier", "classify_text"),
    "evaluate_risk": ("cipherforge.ai.risk_evaluator", "evaluate_risk"),
    "extract_text": ("cipherforge.ai.text_extractor", "extract_text"),
    "extract_text_result": ("cipherforge.ai.text_extractor", "extract_text_result"),
    "scan_directory": ("cipherforge.ai.filesystem_scanner", "scan_directory"),
    "scan_image": ("cipherforge.ai.image_scanner", "scan_image"),
    "scan_image_result": ("cipherforge.ai.image_scanner", "scan_image_result"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    try:
        module_name, attribute_name = _EXPORTS[name]
    except KeyError as exc:
        raise AttributeError(f"module 'cipherforge.ai' has no attribute {name!r}") from exc

    module = import_module(module_name)
    value = getattr(module, attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(list(globals().keys()) + __all__)
