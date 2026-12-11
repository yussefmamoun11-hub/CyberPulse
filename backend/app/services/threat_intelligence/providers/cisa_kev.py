
from app.services.threat_intelligence.base import BaseProvider
from app.services.threat_intelligence.errors import ProviderInvalidResponse
from app.services.threat_intelligence.normalizer import normalize_advisory


class CISAKEVProvider(BaseProvider):
    provider_name = "CISA KEV"
    BASE_URL = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )

    def parse_vulnerability(self, item):
        if not isinstance(item, dict):
            raise ProviderInvalidResponse("CISA KEV entry must be an object")

        cve_id = item.get("cveID")
        if not cve_id:
            raise ProviderInvalidResponse("CISA KEV entry has no CVE ID")

        return normalize_advisory(
            source_name=self.provider_name,
            native_id=cve_id,
            cve_id=cve_id,
            title=item.get("vulnerabilityName") or cve_id,
            summary=item.get("shortDescription"),
            severity=None,
            references=[self.BASE_URL],
            provider_data=item,
            known_exploited=True,
            date_added=item.get("dateAdded"),
            due_date=item.get("dueDate"),
            modified_at=item.get("dateAdded"),
        )

    def parse_response(self, payload):
        if not isinstance(payload, dict):
            raise ProviderInvalidResponse("CISA response must be an object")

        vulnerabilities = payload.get("vulnerabilities")

        if not isinstance(vulnerabilities, list):
            raise ProviderInvalidResponse(
                "CISA response is missing vulnerabilities"
            )

        return [
            self.parse_vulnerability(item)
            for item in vulnerabilities
        ]

    def fetch(self):
        payload = self.get(self.BASE_URL)
        return self.parse_response(payload)

    def lookup(self, cve_id):
        for record in self.fetch():
            if record["cve_id"].upper() == cve_id.upper():
                return record

        return None
