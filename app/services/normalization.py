
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any

from app.models.vulnerability import Vulnerability


def _parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed


def _extract_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions", [])

    for item in descriptions:
        if item.get("lang") == "en":
            return item["value"]

    if descriptions:
        return descriptions[0]["value"]

    return ""


def _extract_cvss(
    metrics: dict[str, Any],
) -> tuple[float | None, str | None, str | None]:
    # Prefer the newest available CVSS version.
    metric_versions = (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    )

    for version_key in metric_versions:
        entries = metrics.get(version_key, [])

        if not entries:
            continue

        # Prefer NVD's primary assessment when available.
        metric = next(
            (
                entry
                for entry in entries
                if entry.get("type") == "Primary"
            ),
            entries[0],
        )

        cvss_data = metric.get("cvssData", {})

        score = cvss_data.get("baseScore")
        severity = (
            cvss_data.get("baseSeverity")
            or metric.get("baseSeverity")
        )
        version = cvss_data.get("version")

        return (
            float(score) if score is not None else None,
            severity,
            version,
        )

    return None, None, None


def _extract_cwe_ids(cve: dict[str, Any]) -> tuple[str, ...]:
    cwe_ids = set()

    for weakness in cve.get("weaknesses", []):
        for item in weakness.get("description", []):
            value = item.get("value", "")

            if value.startswith("CWE-"):
                cwe_ids.add(value)

    return tuple(sorted(cwe_ids))


def normalize_nvd_record(
    record: dict[str, Any],
) -> Vulnerability:
    cve = record.get("cve")

    if not isinstance(cve, dict):
        raise ValueError("Invalid NVD record: missing CVE object")

    cve_id = cve.get("id")
    published = cve.get("published")
    last_modified = cve.get("lastModified")

    if not all((cve_id, published, last_modified)):
        raise ValueError("Invalid NVD record: missing required fields")

    metrics = cve.get("metrics", {})

    cvss_score, cvss_severity, cvss_version = _extract_cvss(metrics)

    reference_urls = tuple(
        reference["url"]
        for reference in cve.get("references", [])
        if reference.get("url")
    )

    return Vulnerability(
        cve_id=cve_id,
        description=_extract_description(cve),
        published_at=_parse_datetime(published),
        last_modified_at=_parse_datetime(last_modified),
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        cvss_version=cvss_version,
        cwe_ids=_extract_cwe_ids(cve),
        reference_urls=reference_urls,
    )


def normalize_nvd_records(
    records: Iterable[dict[str, Any]],
) -> Iterator[Vulnerability]:
    for record in records:
        yield normalize_nvd_record(record)
