
import asyncio

import httpx

from app.collectors.nvd import fetch_nvd_cves
from app.core.config import settings
from app.services.normalization import normalize_nvd_records


async def main() -> None:
    timeout = httpx.Timeout(settings.http_timeout)

    async with httpx.AsyncClient(timeout=timeout) as client:
        records = await fetch_nvd_cves(
            client,
            cve_id="CVE-2021-44228",
        )

    vulnerabilities = normalize_nvd_records(records)

    for vulnerability in vulnerabilities:
        print("CVE ID:", vulnerability.cve_id)
        print("Description:", vulnerability.description)
        print("CVSS Score:", vulnerability.cvss_score)
        print("CVSS Severity:", vulnerability.cvss_severity)
        print("CVSS Version:", vulnerability.cvss_version)
        print("CWE IDs:", vulnerability.cwe_ids)
        print("Published:", vulnerability.published_at)
        print("References:", vulnerability.reference_urls)


if __name__ == "__main__":
    asyncio.run(main())
