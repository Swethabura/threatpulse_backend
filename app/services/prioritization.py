from app.models.vulnerability import PrioritizedVulnerability, Vulnerability
from app.services.risk_scoring import calculate_risk_score, get_risk_level


def prioritize_vulnerabilities(
    vulnerabilities: list[Vulnerability],
) -> list[PrioritizedVulnerability]:

    prioritized = []

    for vulnerability in vulnerabilities:
        score = calculate_risk_score(vulnerability)
        level = get_risk_level(score)

        item = PrioritizedVulnerability(
            vulnerability=vulnerability,
            risk_score=score,
            risk_level=level,
        )

        prioritized.append(item)

    prioritized.sort(key=lambda item: item.risk_score, reverse=True)

    return prioritized
