import time

from app.core.config import settings
from app.services.threat_intelligence.base import BaseProvider
from app.services.threat_intelligence.errors import ProviderInvalidResponse
from app.services.threat_intelligence.normalizer import (
    normalize_advisory,
    parse_datetime,
)


class NVDProvider(BaseProvider):
    provider_name = "NVD"
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, client=None, timeout=None):
        super().__init__(client=client, timeout=timeout)

    def _headers(self):
        if settings.NVD_API_KEY:
            return {"apiKey": settings.NVD_API_KEY}
        return {}

    @staticmethod
    def _english_description(cve):
        for item in cve.get("descriptions", []):
            if item.get("lang") == "en":
                return item.get("value")
        return None

    @staticmethod
    def _extract_cvss(metrics):
        for key in (
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2",
        ):
            entries = metrics.get(key, [])
            if not entries:
                continue

            metric = next(
                (item for item in entries if item.get("type") == "Primary"),
                entries[0],
            )
            data = metric.get("cvssData", {})

            return (
                data.get("baseScore"),
                data.get("vectorString"),
                data.get("baseSeverity") or metric.get("baseSeverity"),
            )

        return None, None, None

    @staticmethod
    def _extract_cpes(configurations):
        cpes = set()

        def walk(node):
            if isinstance(node, dict):
                match = node.get("cpeMatch", [])
                for item in match:
                    criteria = item.get("criteria")
                    if criteria:
                        cpes.add(criteria)

                for value in node.values():
                    walk(value)

            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(configurations)
        return sorted(cpes)

    def parse_cve(self, item):
        cve = item.get("cve", item)

        cve_id = cve.get("id")
        if not cve_id:
            raise ProviderInvalidResponse("NVD CVE has no ID")

        description = self._english_description(cve)
        score, vector, severity = self._extract_cvss(
            cve.get("metrics", {})
        )

        references = [
            ref.get("url")
            for ref in cve.get("references", [])
            if ref.get("url")
        ]

        normalized = normalize_advisory(
            source_name=self.provider_name,
            native_id=cve_id,
            cve_id=cve_id,
            title=cve_id,
            summary=description,
            severity=severity,
            cvss_score=score,
            cvss_vector=vector,
            affected_ranges=cve.get("configurations", []),
            references=references,
            provider_data=item,
            published_at=cve.get("published"),
            modified_at=cve.get("lastModified"),
        )

        normalized["affected_cpes"] = self._extract_cpes(
            cve.get("configurations", [])
        )

        return normalized

    def parse_response(self, payload):
        if not isinstance(payload, dict):
            raise ProviderInvalidResponse("NVD response must be an object")

        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise ProviderInvalidResponse(
                "NVD response is missing vulnerabilities"
            )

        return [self.parse_cve(item) for item in vulnerabilities]

    def lookup(self, cve_id):
        payload = self.get(
            self.BASE_URL,
            params={"cveId": cve_id},
            headers=self._headers(),
        )
        records = self.parse_response(payload)

        return records[0] if records else None

    def fetch(
        self,
        start_index=0,
        results_per_page=2000,
        last_mod_start_date=None,
        last_mod_end_date=None,
        max_pages=None,
        page_delay_seconds=None,
        sleep=None,
        sort_by=None,
    ):
        records = []
        current_index = start_index
        page_count = 0

        while True:
            params = {
                "startIndex": current_index,
                "resultsPerPage": results_per_page,
            }

            if sort_by:
                params["sortBy"] = sort_by

            if last_mod_start_date:
                params["lastModStartDate"] = last_mod_start_date

            if last_mod_end_date:
                params["lastModEndDate"] = last_mod_end_date

            payload = self.get(
                self.BASE_URL,
                params=params,
                headers=self._headers(),
            )

            page_records = self.parse_response(payload)
            records.extend(page_records)

            total_results = payload.get("totalResults", 0)
            returned = len(payload.get("vulnerabilities", []))

            if returned == 0 or current_index + returned >= total_results:
                break

            current_index += returned
            page_count += 1

            if max_pages is not None and page_count >= max_pages:
                break

            delay = page_delay_seconds
            if delay is None:
                delay = (
                    0.7 if settings.NVD_API_KEY else 6.2
                )
            if delay > 0:
                (sleep or time.sleep)(delay)

        return records