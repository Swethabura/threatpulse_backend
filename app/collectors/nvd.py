import logging
from typing import Any

import httpx

from app.core.config import settings
from app.core.exceptions import AppError

logger = logging.getLogger(__name__)


async def fetch_nvd_cves(
    client: httpx.AsyncClient, *, cve_id: str | None = None, results_per_page: int = 10,
    start_index: int = 0
) -> dict[str, Any]:
    params: dict[str, Any] = {"resultsPerPage": results_per_page, "startIndex": start_index}

    if cve_id:
        params["cveId"] = cve_id

    headers = {}

    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key.get_secret_value()

    logger.info("Fetching CVE records from NVD")

    try:
        response = await client.get(
            settings.nvd_api_base_url, params=params, headers=headers
        )
        response.raise_for_status()

        payload = response.json()

    except httpx.TimeoutException as exc:
        logger.exception("NVD request timed out")
        raise AppError(
            status_code=504,
            message="NVD did not respond in time",
            error_code="NVD_TIMEOUT",
        ) from exc

    except httpx.HTTPStatusError as exc:
        logger.exception("NVD returned HTTP status %s", exc.response.status_code)
        raise AppError(
            message="NVD returned an unsuccessful response",
            error_code="NVD_REQUEST_FAILED",
            status_code=502,
        ) from exc

    except httpx.RequestError as exc:
        logger.exception("Unable to connect to NVD")
        raise AppError(
            message="Unable to connect to the NVD service",
            error_code="NVD_CONNECTION_FAILED",
            status_code=502,
        ) from exc

    except ValueError as exc:
        logger.exception("NVD returned invalid JSON")
        raise AppError(
            message="NVD returned an invalid response",
            error_code="NVD_INVALID_RESPONSE",
            status_code=502,
        ) from exc

    if not isinstance(payload, dict) or not isinstance(
        payload.get("vulnerabilities"), list
    ):
        raise AppError(
            message="NVD response has an unexpected structure",
            error_code="NVD_INVALID_RESPONSE",
            status_code=502,
        )

    records = payload["vulnerabilities"]

    logger.info("Successfully fetched %d CVE records", len(records))

    return {
        "records" : records,
        "total_results": payload.get("totalResults", 0),
        "results_per_page": payload.get("resultsPerPage", results_per_page),
        "start_index": payload.get("startIndex", start_index)
    }
