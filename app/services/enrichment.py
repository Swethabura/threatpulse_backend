from dataclasses import replace
from datetime import date
from typing import Any

from app.models.vulnerability import Vulnerability


def enrich_with_kev(
    vulnerabilities: list[Vulnerability],
    kev_records: list[dict[str, Any]],
) -> list[Vulnerability]:

    # Step 1: Create a lookup using CVE IDs.
    key_by_cve = {}

    for record in kev_records:
        cve_id = record.get("cveID")

        if cve_id:
            key_by_cve[cve_id] = record

    # Step 2: Match NVD vulnerabilities with CISA records.
    enriched_vulnerabilities = []

    for vulnerability in vulnerabilities:
        kev_record = key_by_cve.get(vulnerability.cve_id)

        # No CISA match: keep the original vulnerability.
        if kev_record is None:
            enriched_vulnerabilities.append(vulnerability)
            continue

        # CISA match: add the exploitation information.
        enriched_vulnerability = replace(
            vulnerability,
            is_known_exploited=True,
            kev_date_added=date.fromisoformat(kev_record["dateAdded"]),
            kev_due_date=date.fromisoformat(kev_record["dueDate"]),
        )

        enriched_vulnerabilities.append(enriched_vulnerability)

    return enriched_vulnerabilities
