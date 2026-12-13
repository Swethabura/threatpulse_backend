from datetime import datetime, timezone

from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import VulnerabilityResponse


vulnerability = Vulnerability(
    cve_id="CVE-2021-44228",
    description="Example vulnerability",
    published_at=datetime.now(timezone.utc),
    last_modified_at=datetime.now(timezone.utc),
    cvss_score=10.0,
    cvss_severity="CRITICAL",
    cvss_version="3.1",
)

response = VulnerabilityResponse.model_validate(vulnerability)

print(response.model_dump())