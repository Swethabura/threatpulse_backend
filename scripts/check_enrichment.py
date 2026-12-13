import asyncio

import httpx

from app.collectors.cisa import fetch_cisa_kev
from app.collectors.nvd import fetch_nvd_cves
from app.core.config import settings
from app.services.enrichment import enrich_with_kev
from app.services.normalization import normalize_nvd_records


async def main() -> None:
    timeout = httpx.Timeout(settings.http_timeout)
    
    async with httpx.AsyncClient(timeout=timeout) as client:
        # Fetch one known vulnerability from NVD.
        nvd_records = await fetch_nvd_cves(
            client,
            cve_id="CVE-2021-44228"
        )
        
        # Fetch the CISA catalog.
        kev_records = await fetch_cisa_kev(client)
        
    # Convert NVD records into our internal model.
    vulnerabilities = list(normalize_nvd_records(nvd_records))
    
    # Enrich them with CISA information.
    enriched = enrich_with_kev(vulnerabilities, kev_records)
    
    for vulnerability in enriched:
        print("-----------------------------")
        print("CVE:", vulnerability.cve_id)
        print("Description:", vulnerability.description)
        print("CVSS score:", vulnerability.cvss_score)
        print("Known exploited:", vulnerability.is_known_exploited)
        print("KEV date added:", vulnerability.kev_date_added)
        print("KEV due date:", vulnerability.kev_due_date)
        
if __name__== "__main__":
    asyncio.run(main())