import os
import re
from typing import Dict, List


AADHAAR_PATTERN = re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b")
PAN_PATTERN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
PASSPORT_PATTERN = re.compile(r"\b[A-Z][0-9]{7}\b")
CREDIT_CARD_PATTERN = re.compile(r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b")
IFSC_PATTERN = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
UPI_PATTERN = re.compile(r"\b[\w.-]+@[\w.-]+\b")
SECURITY_KEYWORDS = ["password", "secret", "private key", "api_key", "token", "login credentials"]
SENSITIVE_FILENAMES = ["aadhaar", "passport", "insurance", "medical", "bank_statement", "salary"]


def detect_aadhaar(text: str) -> Dict[str, object]:
    aadhaar_matches = AADHAAR_PATTERN.findall(text)
    pan_matches = PAN_PATTERN.findall(text)
    passport_matches = PASSPORT_PATTERN.findall(text)
    return {
        "aadhaar_numbers": len(aadhaar_matches),
        "pan_numbers": len(pan_matches),
        "passport_numbers": len(passport_matches),
        "identity_matches": {
            "aadhaar": aadhaar_matches,
            "pan": pan_matches,
            "passport": passport_matches,
        },
    }


def detect_financial(text: str) -> Dict[str, object]:
    credit_card_matches = CREDIT_CARD_PATTERN.findall(text)
    ifsc_matches = IFSC_PATTERN.findall(text)
    upi_matches = UPI_PATTERN.findall(text)
    return {
        "credit_cards": len(credit_card_matches),
        "ifsc_codes": len(ifsc_matches),
        "upi_ids": len(upi_matches),
        "financial_matches": {
            "credit_cards": credit_card_matches,
            "ifsc_codes": ifsc_matches,
            "upi_ids": upi_matches,
        },
    }


def detect_security_keywords(text: str) -> Dict[str, object]:
    lowered = text.lower()
    matches = [keyword for keyword in SECURITY_KEYWORDS if keyword in lowered]
    return {
        "security_keyword_count": len(matches),
        "security_keywords": matches,
    }


def detect_sensitive_filename(filename: str) -> Dict[str, object]:
    lowered = os.path.basename(filename).lower()
    matches = [keyword for keyword in SENSITIVE_FILENAMES if keyword in lowered]
    return {
        "sensitive_filename_count": len(matches),
        "sensitive_files": [filename] if matches else [],
        "sensitive_filename_keywords": matches,
    }


def detect_sensitive_data(text: str, filename: str = "") -> Dict[str, object]:
    identity = detect_aadhaar(text)
    financial = detect_financial(text)
    security = detect_security_keywords(text)
    filename_result = detect_sensitive_filename(filename) if filename else {
        "sensitive_filename_count": 0,
        "sensitive_files": [],
        "sensitive_filename_keywords": [],
    }
    return {
        **identity,
        **financial,
        **security,
        **filename_result,
    }
