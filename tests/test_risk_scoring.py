from datetime import datetime, timezone

import pytest

from app.models.vulnerability import Vulnerability
from app.services.risk_scoring import calculate_risk_score, get_risk_level


def create_vulnerability(
    cvss_score: float | None, is_known_exploited: bool
) -> Vulnerability:
    return Vulnerability(
        cve_id="CVE-2021-44228",
        description="Test vulnerability",
        published_at=datetime.now(timezone.utc),
        last_modified_at=datetime.now(timezone.utc),
        cvss_score=cvss_score,
        is_known_exploited=is_known_exploited,
    )


@pytest.mark.parametrize(
    (
        "cvss_score",
        "is_known_exploited",
        "expected_score",
        "expected_level",
    ),
        [
            (9.8, True, 10.0, "CRITICAL"),
            (8.5, False, 8.5, "HIGH"),
            (5.5, False, 5.5, "MEDIUM"),
            (2.0, False, 2.0, "LOW"),
            (None, True, 2.0, "LOW"),
        ],
)
def test_rich_score(
    cvss_score,
    is_known_exploited,
    expected_score,
    expected_level,
):
    vulnerability = create_vulnerability(cvss_score, is_known_exploited)

    score = calculate_risk_score(vulnerability)
    level = get_risk_level(score)

    assert score == expected_score
    assert level == expected_level
