import asyncio

import httpx

from app.collectors.cisa import fetch_cisa_kev
from app.core.config import settings


async def main() -> None:
    timeout = httpx.Timeout(settings.http_timeout)
    
    async with httpx.AsyncClient(timeout=timeout) as client:
        records = await fetch_cisa_kev(client)
        
    print("Total KEV records:", len(records))
    
    for record in records[:5]:
        print("------------------------")
        print("CVE:", record["cveID"])
        print("Vendor:", record["vendorProject"])
        print("Product:", record["product"])
        print("Date added:", record["dateAdded"])
        

if __name__ == "__main__":
    asyncio.run(main())