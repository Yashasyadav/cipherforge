"""YOLOv8-based image scanner for the CipherForge AI pipeline.

Architecture notes:
- This module is intentionally focused on offline object detection.
- The scanner loads YOLO weights only from local disk so it never depends on a
  network download at runtime.
- A small label-normalization layer maps model-specific class names into the
  security categories CipherForge cares about: ID cards, documents, credit
  cards, screens, and phones.
"""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from ultralytics import YOLO
except ImportError:  # pragma: no cover - optional dependency
    YOLO = None


SUPPORTED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp"}
MODEL_ENV_VAR = "CIPHERFORGE_YOLO_MODEL"
DEFAULT_MODEL_CANDIDATES = (
    Path(__file__).resolve().parent / "models" / "cipherforge_yolov8.pt",
    Path(__file__).resolve().parent / "models" / "yolov8n.pt",
    Path.cwd() / "models" / "cipherforge_yolov8.pt",
    Path.cwd() / "models" / "yolov8n.pt",
)

# Different YOLO models may expose slightly different class labels. This map
# normalizes them into the categories used by CipherForge policy logic.
LABEL_ALIASES: dict[str, set[str]] = {
    "id_card": {
        "id_card",
        "id-card",
        "identity_card",
        "identity card",
        "national_id",
        "driver_license",
        "drivers_license",
        "license_card",
        "passport",
        "aadhaar",
    },
    "document": {
        "document",
        "paper",
        "page",
        "sheet",
        "form",
        "certificate",
        "invoice",
        "receipt",
        "book",
        "notebook",
        "file",
    },
    "credit_card": {
        "credit_card",
        "credit-card",
        "bank_card",
        "debit_card",
        "payment_card",
        "card",
    },
    "screen": {
        "screen",
        "monitor",
        "display",
        "tv",
        "television",
        "laptop",
        "computer",
        "tablet",
    },
    "phone": {
        "phone",
        "cell_phone",
        "cell phone",
        "cellphone",
        "mobile_phone",
        "mobile phone",
        "smartphone",
        "telephone",
        "iphone",
        "android_phone",
    },
}


@dataclass(frozen=True)
class ImageDetection:
    """Single object detected by YOLO."""

    category: str
    confidence: float
    source: str
    label: str
    bounding_box: tuple[int, int, int, int] | None = None


@dataclass
class ImageScanResult:
    """Structured result used internally by the AI pipeline."""

    path: str
    detections: list[ImageDetection] = field(default_factory=list)
    objects_detected: list[dict[str, float | str]] = field(default_factory=list)
    raw_labels: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    used_yolo: bool = False
    model_path: str = ""


class ImageScanner:
    """Offline YOLOv8 scanner for sensitive-image detection."""

    def __init__(
        self,
        *,
        model_path: str | None = None,
        confidence_threshold: float = 0.25,
    ) -> None:
        self.confidence_threshold = confidence_threshold
        self.model_path = self._resolve_model_path(model_path)
        self._model = self._load_model(self.model_path)

    def scan_image(self, image_path: str) -> ImageScanResult:
        """Load an image, run YOLO detection, and normalize the output."""

        result = ImageScanResult(path=image_path, model_path=str(self.model_path) if self.model_path else "")

        extension = Path(image_path).suffix.lower()
        if extension not in SUPPORTED_IMAGE_EXTENSIONS:
            result.warnings.append("Unsupported image type for YOLO scanning.")
            return result

        if not os.path.exists(image_path):
            result.warnings.append(f"Image does not exist: {image_path}")
            return result

        if self._model is None:
            result.warnings.append(
                "No local YOLO model is available. Place weights in cipherforge/ai/models or set CIPHERFORGE_YOLO_MODEL."
            )
            return result

        detections, raw_labels, warnings = self._run_detection(image_path)
        result.detections = detections
        result.raw_labels = raw_labels
        result.warnings.extend(warnings)
        result.used_yolo = True
        result.objects_detected = self._to_object_payload(detections)
        return result

    def _resolve_model_path(self, requested_path: str | None) -> Path | None:
        candidates: list[Path] = []

        if requested_path:
            candidates.append(Path(requested_path).expanduser())

        env_model = os.environ.get(MODEL_ENV_VAR)
        if env_model:
            candidates.append(Path(env_model).expanduser())

        candidates.extend(DEFAULT_MODEL_CANDIDATES)

        for candidate in candidates:
            try:
                resolved = candidate.resolve(strict=False)
            except OSError:
                resolved = candidate.absolute()
            if resolved.is_file():
                return resolved
        return None

    def _load_model(self, model_path: Path | None) -> Any:
        if YOLO is None or model_path is None:
            return None
        try:
            # Passing a verified local file path avoids Ultralytics download flow.
            return YOLO(str(model_path))
        except Exception:
            return None

    def _run_detection(self, image_path: str) -> tuple[list[ImageDetection], list[str], list[str]]:
        warnings: list[str] = []
        raw_labels: list[str] = []
        detections: list[ImageDetection] = []

        try:
            predictions = self._model.predict(source=image_path, conf=self.confidence_threshold, verbose=False)
        except Exception as exc:
            return [], [], [f"YOLO detection failed: {exc}"]

        for prediction in predictions:
            names = getattr(prediction, "names", {}) or {}
            boxes = getattr(prediction, "boxes", None)
            if boxes is None:
                continue

            for box in boxes:
                label = self._resolve_label(names, box)
                if not label:
                    continue
                raw_labels.append(label)

                category = self._map_label_to_category(label)
                if not category:
                    # Ignore detections that are outside CipherForge's target list.
                    continue

                detections.append(
                    ImageDetection(
                        category=category,
                        confidence=self._extract_confidence(box),
                        source="yolo",
                        label=label,
                        bounding_box=self._extract_bounding_box(box),
                    )
                )

        if not detections:
            warnings.append("YOLO ran successfully but did not find target sensitive objects.")
        return detections, raw_labels, warnings

    def _to_object_payload(self, detections: list[ImageDetection]) -> list[dict[str, float | str]]:
        # The public API returns one entry per normalized label with the highest
        # confidence, which keeps the output small and easy for policy code to use.
        strongest_by_label: dict[str, float] = {}
        for detection in detections:
            current = strongest_by_label.get(detection.category, 0.0)
            if detection.confidence > current:
                strongest_by_label[detection.category] = detection.confidence
        return [
            {"label": label, "confidence": round(confidence, 2)}
            for label, confidence in sorted(strongest_by_label.items())
        ]

    @staticmethod
    def _map_label_to_category(label: str) -> str | None:
        normalized = label.lower().replace("-", "_").strip()
        for category, aliases in LABEL_ALIASES.items():
            if normalized in aliases:
                return category
            if any(alias in normalized for alias in aliases):
                return category
        return None

    @staticmethod
    def _resolve_label(names: Any, box: Any) -> str:
        try:
            class_id = int(box.cls[0].item())
        except Exception:
            return ""

        if isinstance(names, dict):
            return str(names.get(class_id, ""))
        if isinstance(names, list) and 0 <= class_id < len(names):
            return str(names[class_id])
        return ""

    @staticmethod
    def _extract_confidence(box: Any) -> float:
        try:
            return float(box.conf[0].item())
        except Exception:
            return 0.0

    @staticmethod
    def _extract_bounding_box(box: Any) -> tuple[int, int, int, int] | None:
        try:
            return tuple(int(value) for value in box.xyxy[0].tolist())
        except Exception:
            return None


_DEFAULT_SCANNER: ImageScanner | None = None


def _get_default_scanner() -> ImageScanner:
    global _DEFAULT_SCANNER
    if _DEFAULT_SCANNER is None:
        _DEFAULT_SCANNER = ImageScanner()
    return _DEFAULT_SCANNER


def scan_image(image_path: str) -> dict[str, list[dict[str, float | str]]]:
    """Public API requested by CipherForge.

    Returns:
        {
            "objects_detected": [
                {"label": "document", "confidence": 0.88}
            ]
        }
    """

    result = _get_default_scanner().scan_image(image_path)
    return {"objects_detected": result.objects_detected}


def scan_image_result(image_path: str) -> ImageScanResult:
    """Internal helper for callers that need warnings and raw detections."""

    return _get_default_scanner().scan_image(image_path)


def summarize_image_categories(results: list[ImageScanResult]) -> dict[str, int]:
    """Aggregate detected categories across multiple scanned images."""

    counts: Counter[str] = Counter()
    for result in results:
        counts.update(detection.category for detection in result.detections)
    return dict(counts)
