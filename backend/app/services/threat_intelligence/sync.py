
from app.database.session import SessionLocal
from app.services.threat_intelligence.errors import ProviderError
from app.services.threat_intelligence.repository import persist_advisories
from app.services.threat_intelligence.providers import (
    NVDProvider,
    CISAKEVProvider,
    OSVProvider,
    GitHubAdvisoriesProvider,
)


PROVIDER_CLASSES = [
    ("NVD", NVDProvider),
    ("CISA KEV", CISAKEVProvider),
    ("OSV", OSVProvider),
    ("GitHub Security Advisories", GitHubAdvisoriesProvider),
]


def _flatten_records(results):
    records = []

    for result in results or []:
        if isinstance(result, list):
            records.extend(
                item for item in result if isinstance(item, dict)
            )
        elif isinstance(result, dict) and result.get("native_id"):
            records.append(result)

    return records


def _fetch_provider(provider, provider_name, osv_queries=None):
    if provider_name == "OSV":
        if not osv_queries:
            return None

        results = provider.query_batch(osv_queries)
        return _flatten_records(results)

    if not hasattr(provider, "fetch"):
        raise ProviderError(
            f"{provider_name} does not implement fetch"
        )

    return provider.fetch()


def sync_all_providers(osv_queries=None, session_factory=SessionLocal):
    """
    Synchronize each provider independently.

    A failure during initialization, fetching, or persistence
    must not prevent other providers from running.

    OSV requires package queries because it has no global
    advisory catalog endpoint.
    """
    results = {}

    for provider_name, provider_class in PROVIDER_CLASSES:
        provider = None
        db = None

        if provider_name == "OSV" and not osv_queries:
            results[provider_name] = {
                "status": "skipped",
                "reason": "OSV requires package queries",
            }
            continue

        try:
            provider = provider_class()

            advisories = _fetch_provider(
                provider,
                provider_name,
                osv_queries=osv_queries,
            )

            db = session_factory()

            stats = persist_advisories(
                db,
                provider_name,
                advisories or [],
            )

            results[provider_name] = {
                "status": "success",
                **stats,
            }

        except ProviderError as exc:
            results[provider_name] = {
                "status": "failed",
                "error": str(exc),
            }

        except Exception as exc:
            results[provider_name] = {
                "status": "failed",
                "error": f"Unexpected error: {exc}",
            }

        finally:
            if db is not None:
                db.close()

            if provider is not None:
                try:
                    provider.close()
                except Exception:
                    pass

    return results
