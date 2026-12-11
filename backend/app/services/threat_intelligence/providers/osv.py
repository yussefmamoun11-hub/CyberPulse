
from app.services.threat_intelligence.base import BaseProvider
from app.services.threat_intelligence.errors import ProviderInvalidResponse
from app.services.threat_intelligence.normalizer import normalize_advisory


class OSVProvider(BaseProvider):
    provider_name = "OSV"
    BASE_URL = "https://api.osv.dev/v1"

    def parse_vulnerability(self, item):
        if not isinstance(item, dict):
            raise ProviderInvalidResponse("OSV advisory must be an object")

        native_id = item.get("id")
        if not native_id:
            raise ProviderInvalidResponse("OSV advisory has no ID")

        aliases = item.get("aliases") or []
        cve_id = next(
            (
                alias
                for alias in aliases
                if isinstance(alias, str) and alias.startswith("CVE-")
            ),
            None,
        )

        affected = item.get("affected") or []
        package_ecosystem = None
        package_name = None
        affected_ranges = []

        for affected_item in affected:
            if not isinstance(affected_item, dict):
                continue

            package = affected_item.get("package") or {}

            package_ecosystem = (
                package_ecosystem or package.get("ecosystem")
            )
            package_name = package_name or package.get("name")

            affected_ranges.append({
                "package": package,
                "ranges": affected_item.get("ranges", []),
                "versions": affected_item.get("versions", []),
                "ecosystem_specific": affected_item.get(
                    "ecosystem_specific", {}
                ),
                "database_specific": affected_item.get(
                    "database_specific", {}
                ),
            })

        references = [
            ref.get("url")
            for ref in item.get("references", [])
            if isinstance(ref, dict) and ref.get("url")
        ]

        vector = None
        for severity_item in item.get("severity", []):
            if (
                isinstance(severity_item, dict)
                and severity_item.get("type", "").startswith("CVSS")
            ):
                vector = severity_item.get("score")
                break

        database_specific = item.get("database_specific") or {}

        return normalize_advisory(
            source_name=self.provider_name,
            native_id=native_id,
            cve_id=cve_id,
            title=native_id,
            summary=item.get("summary") or item.get("details"),
            severity=database_specific.get("severity"),
            cvss_vector=vector,
            package_ecosystem=package_ecosystem,
            package_name=package_name,
            affected_ranges=affected_ranges,
            aliases=aliases,
            references=references,
            provider_data=item,
            published_at=item.get("published"),
            modified_at=item.get("modified"),
        )

    def parse_response(self, payload):
        if not isinstance(payload, dict):
            raise ProviderInvalidResponse("OSV response must be an object")

        vulnerabilities = payload.get("vulns") or []

        if not isinstance(vulnerabilities, list):
            raise ProviderInvalidResponse("OSV vulns must be a list")

        return [
            self.parse_vulnerability(item)
            for item in vulnerabilities
        ]

    def query_package(self, ecosystem, package_name, version=None):
        body = {
            "package": {
                "ecosystem": ecosystem,
                "name": package_name,
            }
        }

        if version:
            body["version"] = version

        payload = self.post(
            f"{self.BASE_URL}/query",
            json=body,
        )

        return self.parse_response(payload)

    def query_batch(self, queries):
        payload = self.post(
            f"{self.BASE_URL}/querybatch",
            json={"queries": queries},
        )

        if not isinstance(payload, dict):
            raise ProviderInvalidResponse(
                "OSV batch response must be an object"
            )

        results = payload.get("results") or []

        if not isinstance(results, list):
            raise ProviderInvalidResponse(
                "OSV batch results must be a list"
            )

        records = []

        for result in results:
            # An empty result means no matching advisory for that query.
            if result is None:
                continue

            records.extend(self.parse_response(result))

        return records

    def lookup(self, advisory_id):
        payload = self.get(f"{self.BASE_URL}/vulns/{advisory_id}")
        return self.parse_vulnerability(payload)
