from app.core.config import settings
from app.services.threat_intelligence.base import BaseProvider
from app.services.threat_intelligence.errors import ProviderInvalidResponse
from app.services.threat_intelligence.normalizer import normalize_advisory


class GitHubAdvisoriesProvider(BaseProvider):
    provider_name = "GitHub Security Advisories"
    BASE_URL = "https://api.github.com/advisories"

    def _headers(self):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        if settings.GITHUB_TOKEN:
            headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"

        return headers

    def parse_advisory(self, item):
        native_id = item.get("ghsa_id")
        if not native_id:
            raise ProviderInvalidResponse("GitHub advisory has no GHSA ID")

        vulnerabilities = item.get("vulnerabilities", [])
        package_ecosystem = None
        package_name = None
        affected_ranges = []

        for vulnerability in vulnerabilities:
            package = vulnerability.get("package") or {}

            package_ecosystem = (
                package_ecosystem or package.get("ecosystem")
            )
            package_name = package_name or package.get("name")

            affected_ranges.append({
                "package": package,
                "vulnerable_version_range": vulnerability.get(
                    "vulnerable_version_range"
                ),
                "first_patched_version": vulnerability.get(
                    "first_patched_version"
                ),
            })

        cvss = item.get("cvss") or {}
        raw_references = item.get("references") or []
        if not isinstance(raw_references, list):
            raise ProviderInvalidResponse(
                "GitHub advisory references must be a list"
            )

        references = []
        for reference in raw_references:
            if isinstance(reference, str):
                url = reference.strip()
            elif isinstance(reference, dict):
                url = reference.get("url")
                url = url.strip() if isinstance(url, str) else ""
            else:
                url = ""

            if url:
                references.append(url)

        cve_id = item.get("cve_id")

        return normalize_advisory(
            source_name=self.provider_name,
            native_id=native_id,
            cve_id=cve_id,
            title=item.get("summary") or native_id,
            summary=item.get("description"),
            severity=item.get("severity"),
            cvss_score=cvss.get("score"),
            cvss_vector=cvss.get("vector_string"),
            package_ecosystem=package_ecosystem,
            package_name=package_name,
            affected_ranges=affected_ranges,
            aliases=[cve_id] if cve_id else [],
            references=references,
            provider_data=item,
            published_at=item.get("published_at"),
            modified_at=item.get("updated_at"),
        )

    def parse_response(self, payload):
        if not isinstance(payload, list):
            raise ProviderInvalidResponse(
                "GitHub advisories response must be a list"
            )

        return [
            self.parse_advisory(item)
            for item in payload
        ]

    def fetch(self, per_page=100, max_pages=None, params=None):
        records = []
        page = 1

        while True:
            query = dict(params or {})
            query.update({
                "per_page": per_page,
                "page": page,
            })

            payload = self.get(
                self.BASE_URL,
                params=query,
                headers=self._headers(),
            )

            page_records = self.parse_response(payload)
            records.extend(page_records)

            if len(payload) < per_page:
                break

            page += 1

            if max_pages is not None and page > max_pages:
                break

        return records

    def lookup(self, ghsa_id):
        payload = self.get(
            f"{self.BASE_URL}/{ghsa_id}",
            headers=self._headers(),
        )
        return self.parse_advisory(payload)