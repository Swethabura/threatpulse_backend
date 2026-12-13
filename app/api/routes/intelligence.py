import logging

import httpx
from fastapi import APIRouter, Query

from app.collectors.cisa import fetch_cisa_kev
from app.collectors.nvd import fetch_nvd_cves
from app.core.config import settings
from app.core.responses import success_response
from app.schemas.vulnerability import VulnerabilityResponse
from app.services.enrichment import enrich_with_kev
from app.services.normalization import normalize_nvd_records
from app.services.prioritization import prioritize_vulnerabilities
from app.services.report_generator import generate_intelligence_report

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/cves")
async def get_get_vulnerabilities(
    cve_id: str | None = None, results_per_page: int = Query(default=10, le=100, ge=1)
):
    timeout = httpx.Timeout(settings.http_timeout)

    async with httpx.AsyncClient(timeout=timeout) as client:
        records = await fetch_nvd_cves(
            client=client, cve_id=cve_id, results_per_page=results_per_page
        )

    normalized_records = normalize_nvd_records(records)

    response_data = []

    for vulnerability in normalized_records:
        response_item = VulnerabilityResponse.model_validate(vulnerability)

        response_data.append(response_item.model_dump(mode="json"))

    logger.info("Returned %d normalized vulnerabilities", len(response_data))

    return success_response(
        message="Vulnerabilities retrieved successfully",
        data=response_data,
        meta={"count": len(response_data), "source": "NVD"},
    )


@router.get("/cves/enriched")
async def get_enriched_vulnerabilities(
    cve_id: str | None = None,
    results_per_page: int = Query(default=10, ge=1, le=100),
    risk_level: str | None = Query(
        default=None,
        pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$",
    ),
    page: int = Query(default=1, ge=1),
):
    timeout = httpx.Timeout(settings.http_timeout)

    start_index = (page - 1) * results_per_page

    async with httpx.AsyncClient(timeout=timeout) as client:
        # Fetch NVD vulnerability records.
        nvd_result = await fetch_nvd_cves(
            client=client,
            cve_id=cve_id,
            results_per_page=results_per_page,
            start_index=start_index,
        )

        nvd_records = nvd_result["records"]
        total_results = nvd_result["total_results"]

        # Fetch CISA's Known Exploited Vulnerabilities catalog.
        kev_records = await fetch_cisa_kev(client)

    # Normalize NVD records.
    vulnerabilities = list(normalize_nvd_records(nvd_records))

    # Enrich NVD records using CISA data.
    enriched_vulnerabilities = enrich_with_kev(
        vulnerabilities,
        kev_records,
    )

    prioritized_vulnerabilities = prioritize_vulnerabilities(enriched_vulnerabilities)

    if risk_level:
        filtered_vulnerabilities = []

        for item in prioritized_vulnerabilities:
            if item.risk_level == risk_level:
                filtered_vulnerabilities.append(item)

        prioritized_vulnerabilities = filtered_vulnerabilities

    response_data = []

    for item in prioritized_vulnerabilities:
        response_item = VulnerabilityResponse.model_validate(item.vulnerability)

        response_dict = response_item.model_dump(mode="json")

        response_dict["risk_score"] = item.risk_score
        response_dict["risk_level"] = item.risk_level

        response_data.append(response_dict)

    # Count how many returned vulnerabilities are listed in CISA KEV.
    known_exploited_count = 0

    for vulnerability in enriched_vulnerabilities:
        if vulnerability.is_known_exploited:
            known_exploited_count += 1

    logger.info(
        "Returned %d enriched vulnerabilities; %d are known exploited",
        len(response_data),
        known_exploited_count,
    )

    total_pages = (total_results + results_per_page - 1) // results_per_page

    has_next = page < total_pages
    has_previous = page > 1

    return success_response(
        message="Enriched vulnerabilities retrieved successfully",
        data=response_data,
        meta={
            "count": len(response_data),
            "total": total_results,
            "page": page,
            "page_size": results_per_page,
            "total_pages": total_pages,
            "has_next": has_next,
            "has_previous": has_previous,
            "known_exploited_count": known_exploited_count,
            "risk_level_filter": risk_level,
            "sources": ["NVD", "CISA KEV"],
        },
    )


@router.get("/report")
async def get_intelligence_report(
    results_per_page: int = Query(default=10, ge=1, le=100),
    page: int = Query(default=1, ge=1),
):
    start_index = (page - 1) * results_per_page

    timeout = httpx.Timeout(settings.http_timeout)

    async with httpx.AsyncClient(timeout=timeout) as client:
        nvd_result = await fetch_nvd_cves(
            client=client, results_per_page=results_per_page, start_index=start_index
        )

        kev_records = await fetch_cisa_kev(client)

    nvd_records = nvd_result["records"]

    vulnerabilities = list(normalize_nvd_records(nvd_records))

    enriched_vulnerabilities = enrich_with_kev(vulnerabilities, kev_records)

    prioritized_vulnerabilities = prioritize_vulnerabilities(enriched_vulnerabilities)

    report = generate_intelligence_report(prioritized_vulnerabilities)

    # Convert dataclass objects into API-friendly dictionaries.
    top_risks = []

    for item in report["top_risks"]:
        vulnerability = item.vulnerability

        top_risks.append(
            {
                "cve_id": vulnerability.cve_id,
                "description": vulnerability.description,
                "risk_score": item.risk_score,
                "risk_level": item.risk_level,
                "cvss_score": vulnerability.cvss_score,
                "is_known_exploited": vulnerability.is_known_exploited,
            }
        )

    report["top_risks"] = top_risks

    total_results = nvd_result["total_results"]

    total_pages = (total_results + results_per_page - 1) // results_per_page

    return success_response(
        message="Intelligence report generated successfully",
        data=report,
        meta={
            "page": page,
            "page_size": results_per_page,
            "total": total_results,
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_previous": page > 1,
            "sources": ["NVD", "CISA KEV"],
        },
    )
