import logging
from typing import Any

import httpx

from app.core.config import settings
from app.core.exceptions import AppError

logger = logging.getLogger(__name__)


async def fetch_cisa_kev(
    client: httpx.AsyncClient
) -> list[dict[str, Any]]:
    
    logger.info("Fetching CISA KEV catalog")
    
    try:
        response = await client.get(settings.cisa_kev_url)
        response.raise_for_status()
        
        payload = response.json()
        
    except httpx.Timeout as exc:
        logger.exception("CISA request timeout")
        
        raise AppError(
            message="CISA did not respond in time",
            error_code="CISA_TIMEOUT",
            status_code=504
        ) from exc
        
    except httpx.HTTPStatusError as exc:
        logger.exception("CISA returned HTTP %s", exc.response.status_code)
        
        raise AppError(
            message="CISA returned an unsuccessful response",
            error_code="CISA_REQUEST_FAILED",
            status_code=502
        ) from exc
        
    except httpx.RequestError as exc:
        logger.exception("Unable to connect to CISA")
        
        raise AppError(
            message="Unable to connect to CISA",
            error_code="CISA_CONNECTION_FAILED",
            status_code=502
        ) from exc
        
    except ValueError as exc:
        logger.exception("CISA returned invalid JSON")

        raise AppError(
            message="CISA returned an invalid response",
            error_code="CISA_INVALID_RESPONSE",
            status_code=502,
        ) from exc
        
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("vulnerabilities"), list)
    ):
         raise AppError(
            message="CISA response has an unexpected structure",
            error_code="CISA_INVALID_RESPONSE",
            status_code=502,
        )
         
    records = payload["vulnerabilities"]
    
    logger.info(
        "Successfully fetched %d KEV records",
        len(records),
    )
    
    return records