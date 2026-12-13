from app.models.vulnerability import Vulnerability

KEV_BONUS = 2.0


def calculate_risk_score(vulnerability: Vulnerability) -> float:

    score = vulnerability.cvss_score or 0.0

    if vulnerability.is_known_exploited:
        score += KEV_BONUS

    if score > 10.0:
        score = 10.0

    return round(score, 1)


def get_risk_level(score: float) -> str:

    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"

    return "LOW"
