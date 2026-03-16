"""Sensitive-text classification for the CipherForge AI pipeline.

Architecture notes:
- spaCy provides named-entity recognition so we can detect names and
  address-like location references from natural language text.
- Presidio Analyzer provides ready-made PII recognizers for common entities
  such as emails, phone numbers, and credit cards.
- Regex rules and keyword signals augment the AI stack for project-specific
  patterns such as secrets, private keys, crypto wallets, and suspicious
  malware-oriented command content.
- The public analyze_text() function returns a compact dictionary for the next
  AI stage, while compatibility helpers preserve the richer internal dataclass.
"""

from __future__ import annotations

import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Allow `python cipherforge/ai/text_classifier.py` from the repo root by adding
# the project root to sys.path when the module is executed as a script.
if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cipherforge.ai.text_extractor import TextExtractor

try:
    import spacy
except ImportError:  # pragma: no cover - optional dependency
    spacy = None

try:
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
except ImportError:  # pragma: no cover - optional dependency
    AnalyzerEngine = None
    NlpEngineProvider = None


SPACY_MODEL_NAME = "en_core_web_sm"
MAX_ANALYSIS_CHARS = 200_000

# tldextract may try to refresh public suffix data over the network when email
# recognition runs. In offline/sandboxed environments we suppress those noisy
# library logs and let the built-in snapshot continue working.
logging.getLogger("tldextract").setLevel(logging.CRITICAL)

# Presidio entity labels are normalized here so the rest of CipherForge only
# needs to reason about one consistent set of entity names.
PRESIDIO_ENTITY_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL_ADDRESS",
    "PHONE_NUMBER": "PHONE_NUMBER",
    "CREDIT_CARD": "CREDIT_CARD",
    "PERSON": "NAME",
    "LOCATION": "ADDRESS",
}

# Regex augmentation fills the gaps for project-specific identifiers that are
# important to secure wipe decisions.
REGEX_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "ID_NUMBER": [
        re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        re.compile(r"\b[A-Z][0-9]{7}\b"),
    ],
    "BANK_ACCOUNT": [
        re.compile(r"\b(?:account|acct|a/c|iban)[:\s-]*[A-Z0-9-]{8,34}\b", re.IGNORECASE),
        re.compile(r"\b\d{9,18}\b"),
    ],
    "ADDRESS": [
        re.compile(
            r"\b\d{1,5}\s+[A-Za-z0-9.,' -]+\s(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|sector|block)\b",
            re.IGNORECASE,
        )
    ],
    "AUTH_SECRET": [
        re.compile(
            r"(?i)\b(?:password|passwd|passphrase|pwd|pin|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token)\b\s*[:=]\s*[^\s,;]{4,}"
        ),
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-=]+(?:\.[A-Za-z0-9._\-=]+){0,2}"),
    ],
    "PRIVATE_KEY": [
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"\bssh-rsa\s+[A-Za-z0-9+/=]{40,}"),
    ],
    "CRYPTO_WALLET": [
        re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b"),
        re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    ],
}

# Keyword signals catch malicious tooling references even when they are not
# traditional PII entities.
KEYWORD_SIGNALS: dict[str, tuple[str, ...]] = {
    "MALICIOUS_COMMAND": (
        "powershell -enc",
        "invoke-expression",
        "downloadstring(",
        "invoke-webrequest",
        "certutil -urlcache",
        "regsvr32",
        "rundll32",
        "mshta",
        "schtasks /create",
        "wmic process call create",
        "mimikatz",
        "reverse shell",
        "credential dump",
        "cobalt strike",
        "beacon",
        "ransomware",
        "keylogger",
        "data exfiltration",
    ),
    "AUTH_SECRET": (
        "seed phrase",
        "mnemonic phrase",
        "recovery phrase",
        "login credentials",
    ),
}

ENTITY_WEIGHTS: dict[str, int] = {
    "ID_NUMBER": 2,
    "EMAIL_ADDRESS": 1,
    "PHONE_NUMBER": 1,
    "BANK_ACCOUNT": 3,
    "ADDRESS": 1,
    "NAME": 1,
    "CREDIT_CARD": 4,
    "AUTH_SECRET": 4,
    "PRIVATE_KEY": 5,
    "CRYPTO_WALLET": 2,
    "MALICIOUS_COMMAND": 4,
}


@dataclass(frozen=True)
class SensitiveEntity:
    """Single normalized sensitive entity used throughout the pipeline."""

    entity_type: str
    confidence: float
    source: str
    value: str = ""
    start: int | None = None
    end: int | None = None


@dataclass
class TextClassificationResult:
    """Richer text-analysis output kept for internal pipeline compatibility."""

    path: str = ""
    text_length: int = 0
    sensitive_entities: list[SensitiveEntity] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    entities_detected: list[dict[str, Any]] = field(default_factory=list)
    risk_score: int = 0
    warnings: list[str] = field(default_factory=list)


class TextClassifier:
    """Combine spaCy, Presidio, and heuristic rules into one text analyzer."""

    def __init__(self, *, language: str = "en") -> None:
        self.language = language
        self._startup_warnings: list[str] = []
        self._nlp = self._load_spacy_model()
        self._presidio = self._load_presidio()

    def analyze_text(self, text: str) -> dict[str, Any]:
        """Return the compact result structure requested by CipherForge."""

        result = self.analyze(text)
        return {
            "entities_detected": result.entities_detected,
            "risk_score": result.risk_score,
            "warnings": result.warnings,
            "keywords": result.keywords,
        }

    def analyze(self, text: str, *, path: str = "") -> TextClassificationResult:
        """Run text analysis and keep the richer internal representation."""

        warnings = list(self._startup_warnings)
        if not text:
            return TextClassificationResult(path=path, text_length=0, warnings=warnings)

        normalized_text = text[:MAX_ANALYSIS_CHARS]
        if len(text) > MAX_ANALYSIS_CHARS:
            warnings.append(f"Text truncated to {MAX_ANALYSIS_CHARS} characters for analysis.")

        sensitive_entities = self._collect_entities(normalized_text, warnings)
        entities_detected = self._summarize_entities(sensitive_entities)
        keywords = self._extract_keyword_summaries(sensitive_entities)
        risk_score = self._calculate_risk_score(sensitive_entities)

        return TextClassificationResult(
            path=path,
            text_length=len(normalized_text),
            sensitive_entities=sensitive_entities,
            keywords=keywords,
            entities_detected=entities_detected,
            risk_score=risk_score,
            warnings=warnings,
        )

    def analyze_file(self, file_path: str, *, extractor: TextExtractor | None = None) -> dict[str, Any]:
        """Convenience helper for file-based workflows."""

        result = self.classify_file(file_path, extractor=extractor)
        return {
            "entities_detected": result.entities_detected,
            "risk_score": result.risk_score,
            "warnings": result.warnings,
            "keywords": result.keywords,
        }

    def classify_file(self, file_path: str, *, extractor: TextExtractor | None = None) -> TextClassificationResult:
        """Compatibility helper used by other AI pipeline components."""

        active_extractor = extractor or TextExtractor()
        extracted = active_extractor.extract(file_path)
        result = self.analyze(extracted.text, path=file_path)
        result.warnings.extend(extracted.warnings)
        return result

    def _collect_entities(self, text: str, warnings: list[str]) -> list[SensitiveEntity]:
        deduplicated: dict[tuple[str, int | None, int | None, str], SensitiveEntity] = {}

        for entity in self._detect_with_presidio(text, warnings):
            deduplicated[self._entity_key(entity)] = entity

        for entity in self._detect_with_spacy(text, warnings):
            deduplicated.setdefault(self._entity_key(entity), entity)

        for entity in self._detect_with_regex(text):
            deduplicated.setdefault(self._entity_key(entity), entity)

        for entity in self._detect_with_keyword_signals(text):
            deduplicated.setdefault(self._entity_key(entity), entity)

        return list(deduplicated.values())

    def _load_spacy_model(self) -> Any:
        if spacy is None:
            self._startup_warnings.append("spaCy is not installed; spaCy-based entity detection is disabled.")
            return None

        try:
            return spacy.load(SPACY_MODEL_NAME)
        except Exception as exc:
            self._startup_warnings.append(
                f"spaCy model '{SPACY_MODEL_NAME}' could not be loaded: {exc}"
            )
            return None

    def _load_presidio(self) -> Any:
        if AnalyzerEngine is None or NlpEngineProvider is None:
            self._startup_warnings.append("Presidio Analyzer is not installed; PII detection will be partial.")
            return None

        try:
            provider = NlpEngineProvider(
                nlp_configuration={
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": self.language, "model_name": SPACY_MODEL_NAME}],
                }
            )
            nlp_engine = provider.create_engine()
            return AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=[self.language])
        except Exception as exc:
            self._startup_warnings.append(f"Presidio Analyzer could not be initialized: {exc}")
            return None

    def _detect_with_presidio(self, text: str, warnings: list[str]) -> list[SensitiveEntity]:
        if self._presidio is None:
            return []

        try:
            findings = self._presidio.analyze(
                text=text,
                language=self.language,
                entities=list(PRESIDIO_ENTITY_MAP.keys()),
            )
        except Exception as exc:
            warnings.append(f"Presidio analysis failed: {exc}")
            return []

        entities: list[SensitiveEntity] = []
        for finding in findings:
            source_type = str(getattr(finding, "entity_type", "UNKNOWN"))
            normalized_type = PRESIDIO_ENTITY_MAP.get(source_type)
            if not normalized_type:
                continue

            start = int(getattr(finding, "start", 0))
            end = int(getattr(finding, "end", 0))
            entities.append(
                SensitiveEntity(
                    entity_type=normalized_type,
                    confidence=float(getattr(finding, "score", 0.5)),
                    source="presidio",
                    value=text[start:end],
                    start=start,
                    end=end,
                )
            )
        return entities

    def _detect_with_spacy(self, text: str, warnings: list[str]) -> list[SensitiveEntity]:
        if self._nlp is None:
            return []

        try:
            doc = self._nlp(text)
        except Exception as exc:
            warnings.append(f"spaCy analysis failed: {exc}")
            return []

        entities: list[SensitiveEntity] = []
        for entity in doc.ents:
            if entity.label_ == "PERSON":
                entities.append(
                    SensitiveEntity(
                        entity_type="NAME",
                        confidence=0.78,
                        source="spacy",
                        value=entity.text,
                        start=entity.start_char,
                        end=entity.end_char,
                    )
                )
            elif entity.label_ in {"GPE", "LOC", "FAC"}:
                entities.append(
                    SensitiveEntity(
                        entity_type="ADDRESS",
                        confidence=0.7,
                        source="spacy",
                        value=entity.text,
                        start=entity.start_char,
                        end=entity.end_char,
                    )
                )
        return entities

    def _detect_with_regex(self, text: str) -> list[SensitiveEntity]:
        entities: list[SensitiveEntity] = []
        for entity_type, patterns in REGEX_PATTERNS.items():
            for pattern in patterns:
                for match in pattern.finditer(text):
                    if entity_type == "BANK_ACCOUNT" and not self._is_bank_account_context(match.group(0), text, match.start()):
                        continue
                    entities.append(
                        SensitiveEntity(
                            entity_type=entity_type,
                            confidence=0.88,
                            source="regex",
                            value=match.group(0),
                            start=match.start(),
                            end=match.end(),
                        )
                    )
        return entities

    def _detect_with_keyword_signals(self, text: str) -> list[SensitiveEntity]:
        normalized_text = text.lower()
        entities: list[SensitiveEntity] = []
        for entity_type, keywords in KEYWORD_SIGNALS.items():
            for keyword in keywords:
                start = normalized_text.find(keyword)
                while start != -1:
                    end = start + len(keyword)
                    entities.append(
                        SensitiveEntity(
                            entity_type=entity_type,
                            confidence=0.78 if entity_type == "AUTH_SECRET" else 0.86,
                            source="keyword",
                            value=self._build_keyword_excerpt(text, start, end),
                            start=start,
                            end=end,
                        )
                    )
                    start = normalized_text.find(keyword, end)
        return entities

    def _extract_keyword_summaries(self, entities: list[SensitiveEntity]) -> list[str]:
        summaries: list[str] = []
        seen: set[str] = set()
        for entity in entities:
            if entity.source != "keyword":
                continue
            snippet = entity.value.strip()
            if snippet and snippet not in seen:
                seen.add(snippet)
                summaries.append(snippet)
        return summaries

    def _summarize_entities(self, entities: list[SensitiveEntity]) -> list[dict[str, Any]]:
        # The API returns one entry per entity type with the strongest confidence,
        # which keeps the result readable for UI and policy layers.
        summary: dict[str, float] = {}
        for entity in entities:
            current = summary.get(entity.entity_type, 0.0)
            if entity.confidence > current:
                summary[entity.entity_type] = entity.confidence
        return [
            {"type": entity_type, "confidence": round(confidence, 2)}
            for entity_type, confidence in sorted(summary.items())
        ]

    def _calculate_risk_score(self, entities: list[SensitiveEntity]) -> int:
        # The score is intentionally capped at 10 so later policy steps can use
        # a simple severity scale. We score by entity type so repeated mentions
        # of the same concept do not inflate the total too aggressively.
        if not entities:
            return 0

        counts = Counter(entity.entity_type for entity in entities)
        score = 0
        for entity_type, count in counts.items():
            score += ENTITY_WEIGHTS.get(entity_type, 1)
            if count > 1 and entity_type in {"BANK_ACCOUNT", "CREDIT_CARD", "AUTH_SECRET", "PRIVATE_KEY", "MALICIOUS_COMMAND"}:
                score += 1
        return min(score, 10)

    @staticmethod
    def _entity_key(entity: SensitiveEntity) -> tuple[str, int | None, int | None, str]:
        return (entity.entity_type, entity.start, entity.end, entity.value)

    @staticmethod
    def _is_bank_account_context(match_text: str, text: str, start: int) -> bool:
        # Long numbers alone create false positives, so we only accept them as
        # bank accounts when nearby context mentions account-related keywords.
        if any(keyword in match_text.lower() for keyword in ("account", "acct", "iban", "a/c")):
            return True
        window = text[max(0, start - 40): start + 40].lower()
        return any(keyword in window for keyword in ("account", "acct", "iban", "a/c", "bank", "routing"))

    @staticmethod
    def _build_keyword_excerpt(text: str, start: int, end: int) -> str:
        left = max(0, start - 18)
        right = min(len(text), end + 42)
        snippet = text[left:right].replace("\n", " ").strip()
        return snippet[:80]


_DEFAULT_CLASSIFIER: TextClassifier | None = None


def _get_default_classifier() -> TextClassifier:
    global _DEFAULT_CLASSIFIER
    if _DEFAULT_CLASSIFIER is None:
        _DEFAULT_CLASSIFIER = TextClassifier()
    return _DEFAULT_CLASSIFIER


def analyze_text(text: str) -> dict[str, Any]:
    """Public API requested by the CipherForge AI pipeline."""

    return _get_default_classifier().analyze_text(text)


def classify_text(text: str, *, path: str = "") -> TextClassificationResult:
    """Compatibility helper that returns the internal dataclass result."""

    return _get_default_classifier().analyze(text, path=path)


def classify_file(file_path: str) -> TextClassificationResult:
    """Extract text from a file and return the internal dataclass result."""

    return _get_default_classifier().classify_file(file_path)


if __name__ == "__main__":
    print("CipherForge text_classifier module loaded. Use analyze_text(text) or python -m cipherforge.ai.text_classifier.")
