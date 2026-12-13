from app.models.vulnerability import PrioritizedVulnerability


def get_risk_distribution(
    vulnerability: list[PrioritizedVulnerability],
) -> dict[str, int]:
    distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for item in vulnerability:
        risk_level = item.risk_level

        if risk_level in distribution:
            distribution[risk_level] += 1

    return distribution


def count_known_exploited(
    vulnerabilities: list[PrioritizedVulnerability],
) -> int:
    count = 0

    for item in vulnerabilities:
        if item.vulnerability.is_known_exploited:
            count += 1

    return count


def get_top_risks(
    vulnerabilities: list[PrioritizedVulnerability],
    limit: int = 5,
) -> list[PrioritizedVulnerability]:

    return vulnerabilities[:limit]


def get_common_weakness(
    vulnerabilities: list[PrioritizedVulnerability], limit: int = 5
) -> list[dict[str, int | str]]:

    weakness_counts = {}

    for item in vulnerabilities:
        for cwe_id in item.vulnerability.cwe_ids:
            if cwe_id not in weakness_counts:
                weakness_counts[cwe_id] = 0

            weakness_counts[cwe_id] += 1

    sorted_weakness = sorted(
        weakness_counts.items(), key=lambda item: item[1], reverse=True
    )

    common_weaknesses = []

    for cwe_id, count in sorted_weakness[:limit]:
        common_weaknesses.append(
            {
                "cwe_id": cwe_id,
                "count": count,
            }
        )

    return common_weaknesses


def generate_security_summary(
    total_analyzed: int, risk_distribution: dict[str, int], known_exploited_count: int
) -> str:

    critical_count = risk_distribution["CRITICAL"]
    high_count = risk_distribution["HIGH"]

    if total_analyzed == 0:
        return "No vulnerabilities were found during this analysis."

    if critical_count > 0:
        summary = f"Analysis identified {critical_count} critical vulnerabilities. "
    elif high_count > 0:
        summary = f"Analysis identified {high_count} high-risk vulnerabilities. "
    else:
        summary = "No critical or high-risk vulnerabilities were identified. "

    summary += (
        f"{known_exploited_count} vulnerabilities are known to be "
        "actively exploited according to the CISA KEV catalog."
    )

    return summary


def generate_intelligence_report(
    vulnerabilities: list[PrioritizedVulnerability],
) -> dict:

    total_analyzed = len(vulnerabilities)

    risk_distribution = get_risk_distribution(vulnerabilities)

    known_exploited_count = count_known_exploited(vulnerabilities)

    top_risks = get_top_risks(vulnerabilities)

    common_weaknesses = get_common_weakness(vulnerabilities)

    security_summary = generate_security_summary(
        total_analyzed=total_analyzed,
        risk_distribution=risk_distribution,
        known_exploited_count=known_exploited_count,
    )

    return {
        "total_analyzed": total_analyzed,
        "risk_distribution": risk_distribution,
        "known_exploited_count": known_exploited_count,
        "top_risks": top_risks,
        "common_weaknesses": common_weaknesses,
        "security_summary": security_summary,
    }
