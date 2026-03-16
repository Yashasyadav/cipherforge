from typing import Dict, List


SCORES = {
    "aadhaar_numbers": 5,
    "pan_numbers": 3,
    "passport_numbers": 4,
    "ifsc_codes": 4,
    "upi_ids": 4,
    "credit_cards": 5,
    "security_keyword_count": 3,
    "sensitive_filename_count": 2,
}


def analyze_risk(detection_result: Dict[str, object]) -> Dict[str, object]:
    score = 0
    issues: List[str] = []

    if detection_result.get("aadhaar_numbers", 0):
        score += SCORES["aadhaar_numbers"]
        issues.append("Aadhaar numbers detected")
    if detection_result.get("pan_numbers", 0):
        score += SCORES["pan_numbers"]
        issues.append("PAN numbers detected")
    if detection_result.get("passport_numbers", 0):
        score += SCORES["passport_numbers"]
        issues.append("Passport numbers detected")
    if detection_result.get("ifsc_codes", 0):
        score += SCORES["ifsc_codes"]
        issues.append("Bank IFSC codes detected")
    if detection_result.get("upi_ids", 0):
        score += SCORES["upi_ids"]
        issues.append("UPI IDs detected")
    if detection_result.get("credit_cards", 0):
        score += SCORES["credit_cards"]
        issues.append("Credit card numbers detected")
    if detection_result.get("security_keyword_count", 0):
        score += SCORES["security_keyword_count"]
        issues.append("Security keywords detected")
    if detection_result.get("sensitive_filename_count", 0):
        score += SCORES["sensitive_filename_count"]
        issues.append("Sensitive filenames detected")

    if score >= 9:
        risk_level = "HIGH"
    elif score >= 4:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "issues_found": issues,
        "detection_summary": detection_result,
    }
