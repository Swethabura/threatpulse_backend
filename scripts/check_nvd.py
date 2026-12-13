import asyncio

import httpx

from app.collectors.nvd import fetch_nvd_cves
from app.core.config import settings


async def main() -> None:
    timeout = httpx.Timeout(settings.http_timeout)
    
    async with httpx.AsyncClient(timeout=timeout) as client:
        records = await fetch_nvd_cves(
            client,
            cve_id="CVE-2021-44228"
        )
        
    for record in records:
        cve = record["cve"]
        
        description = next(
            (
                item["value"]
                for item in cve.get("descriptions", [])
                if item.get("lang") == "en"
            ),
            "No English description available",
        )
        
        print(f"CVE ID: {cve['id']}")
        print(f"Description: {description}")
        
if __name__ == "__main__":
    asyncio.run(main())