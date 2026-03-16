"""Risk evaluation for the CipherForge pre-wipe AI pipeline.

Architecture notes:
- This module sits between the AI detectors and the wipe engine.
- It accepts outputs from text_classifier and image_scanner, converts them into
  one combined risk score, and returns a policy recommendation.
- The scoring intentionally uses a small 0-10 scale so it is easy to review in
  the UI before a destructive wipe action begins.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
import sys

# Allow `python cipherforge/ai/risk_evaluator.py` from the repo root by adding
# the project root to sys.path when the module is executed as a script.
if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cipherforge.ai.image_scanner import ImageScanResult
from cipherforge.ai.text_classifier import TextClassificationResult


SENSITIVE_IMAGE_LABELS = {"id_card", "document", "credit_card", "screen", "phone"}

TEXT_ENTITY_RISK_SCORES = {
    "EMAIL_ADDRESS": 2,
    "PHONE_NUMBER": 2,
    "NAME": 1,
    "ADDRESS": 1,
    "ID_NUMBER": 3,
    "BANK_ACCOUNT": 3,
    "CREDIT_CARD": 4,
    "AUTH_SECRET": 4,
    "PRIVATE_KEY": 5,
    "CRYPTO_WALLET": 2,
    "MALICIOUS_COMMAND": 4,
}
IMAGE_OBJECT_RISK_SCORES = {
    "id_card": 4,
    "document": 3,
    "credit_card": 4,
    "screen": 2,
    "phone": 2,
}
MAX_TEXT_RESULT_SCORE = 8
MAX_IMAGE_RESULT_SCORE = 8
MAX_RISK_SCORE = 10

LOW_RECOMMENDATION = "Allow wipe to proceed"
MEDIUM_RECOMMENDATION = "Ask user to review the findings before wipe"
HIGH_RECOMMENDATION = "Block wipe until user authorization"


@dataclass(frozen=True)
class RiskContribution:
    """Small audit record showing why the total risk increased."""

    source: str
    label: str
    score: int
    reason: str


@dataclass
class RiskEvaluation:
    """Combined decision produced before the wipe engine runs."""

    risk_score: int
    risk_level: str
    recommendation: str
    contributions: list[RiskContribution] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "recommendation": self.recommendation,
            "contributions": [
                {
                    "source": item.source,
                    "label": item.label,
                    "score": item.score,
                    "reason": item.reason,
                }
                for item in self.contributions
            ],
        }


class RiskEvaluator:
    """Combine text and image findings into a single pre-wipe decision."""

    def evaluate(
        self,
        *,
        text_result: TextClassificationResult | dict[str, Any] | None = None,
        image_result: ImageScanResult | dict[str, Any] | None = None,
        text_results: Iterable[TextClassificationResult | dict[str, Any]] = (),
        image_results: Iterable[ImageScanResult | dict[str, Any]] = (),
    ) -> RiskEvaluation:
        normalized_text_results = self._coerce_text_results(text_result, text_results)
        normalized_image_results = self._coerce_image_results(image_result, image_results)

        contributions: list[RiskContribution] = []
        risk_score = 0

        for result in normalized_text_results:
            entity_types = self._extract_text_entity_types(result)
            if entity_types:
                weighted_score = sum(TEXT_ENTITY_RISK_SCORES.get(entity_type, 2) for entity_type in entity_types)
                reported_score = self._extract_text_result_score(result)
                increment = min(max(weighted_score, reported_score), MAX_TEXT_RESULT_SCORE)
                risk_score += increment
                contributions.append(
                    RiskContribution(
                        source="text_classifier",
                        label=", ".join(entity_types),
                        score=increment,
                        reason=f"Sensitive text entities detected: {', '.join(entity_types)}.",
                    )
                )

        for result in normalized_image_results:
            object_labels = self._extract_sensitive_object_labels(result)
            if object_labels:
                increment = min(
                    sum(IMAGE_OBJECT_RISK_SCORES.get(label, 2) for label in object_labels),
                    MAX_IMAGE_RESULT_SCORE,
                )
                risk_score += increment
                contributions.append(
                    RiskContribution(
                        source="image_scanner",
                        label=", ".join(object_labels),
                        score=increment,
                        reason=f"Sensitive visual objects detected: {', '.join(object_labels)}.",
                    )
                )

        risk_score = min(risk_score, MAX_RISK_SCORE)
        risk_level = self._determine_risk_level(risk_score)
        recommendation = self._build_recommendation(risk_level)

        return RiskEvaluation(
            risk_score=risk_score,
            risk_level=risk_level,
            recommendation=recommendation,
            contributions=contributions,
        )

    def _coerce_text_results(
        self,
        single_result: TextClassificationResult | dict[str, Any] | None,
        many_results: Iterable[TextClassificationResult | dict[str, Any]],
    ) -> list[TextClassificationResult | dict[str, Any]]:
        results = list(many_results)
        if single_result is not None:
            results.append(single_result)
        return results

    def _coerce_image_results(
        self,
        single_result: ImageScanResult | dict[str, Any] | None,
        many_results: Iterable[ImageScanResult | dict[str, Any]],
    ) -> list[ImageScanResult | dict[str, Any]]:
        results = list(many_results)
        if single_result is not None:
            results.append(single_result)
        return results

    def _extract_text_entity_types(self, result: TextClassificationResult | dict[str, Any]) -> list[str]:
        # The evaluator supports either the internal dataclass or the public
        # dictionary returned by analyze_text().
        entity_types: set[str] = set()

        if isinstance(result, TextClassificationResult):
            for entity in result.sensitive_entities:
                entity_types.add(entity.entity_type)
            for item in result.entities_detected:
                entity_type = str(item.get("type", "")).strip()
                if entity_type:
                    entity_types.add(entity_type)
        else:
            for item in result.get("entities_detected", []):
                entity_type = str(item.get("type", "")).strip()
                if entity_type:
                    entity_types.add(entity_type)

        return sorted(entity_types)

    def _extract_text_result_score(self, result: TextClassificationResult | dict[str, Any]) -> int:
        if isinstance(result, TextClassificationResult):
            return int(result.risk_score)
        return int(result.get("risk_score", 0) or 0)

    def _extract_sensitive_object_labels(self, result: ImageScanResult | dict[str, Any]) -> list[str]:
        # The evaluator supports either the internal dataclass or the public
        # dictionary returned by scan_image().
        labels: set[str] = set()

        if isinstance(result, ImageScanResult):
            for detection in result.detections:
                if detection.category in SENSITIVE_IMAGE_LABELS:
                    labels.add(detection.category)
            for item in result.objects_detected:
                label = str(item.get("label", "")).strip()
                if label in SENSITIVE_IMAGE_LABELS:
                    labels.add(label)
        else:
            for item in result.get("objects_detected", []):
                label = str(item.get("label", "")).strip()
                if label in SENSITIVE_IMAGE_LABELS:
                    labels.add(label)

        return sorted(labels)

    @staticmethod
    def _determine_risk_level(score: int) -> str:
        if score >= 8:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _build_recommendation(risk_level: str) -> str:
        if risk_level == "HIGH":
            return HIGH_RECOMMENDATION
        if risk_level == "MEDIUM":
            return MEDIUM_RECOMMENDATION
        return LOW_RECOMMENDATION


def evaluate_risk(
    text_result: TextClassificationResult | dict[str, Any] | None = None,
    image_result: ImageScanResult | dict[str, Any] | None = None,
    *,
    text_results: Iterable[TextClassificationResult | dict[str, Any]] = (),
    image_results: Iterable[ImageScanResult | dict[str, Any]] = (),
) -> dict[str, Any]:
    """Public helper used before the wipe engine runs.

    Example return:
        {
            "risk_level": "HIGH",
            "recommendation": "Block wipe until user authorization"
        }
    """

    evaluator = RiskEvaluator()
    result = evaluator.evaluate(
        text_result=text_result,
        image_result=image_result,
        text_results=text_results,
        image_results=image_results,
    )
    return result.to_dict()


if __name__ == "__main__":
    print("CipherForge risk_evaluator module loaded. Use evaluate_risk(...) before starting the wipe engine.")
