
import httpx

from app.core.config import settings
from app.services.threat_intelligence.errors import (
    ProviderHTTPError,
    ProviderInvalidResponse,
    ProviderRateLimitError,
    ProviderTimeoutError,
)


class BaseProvider:
    provider_name = "unknown"

    def __init__(self, client=None, timeout=None):
        self.timeout = (
            settings.THREAT_INTEL_TIMEOUT_SECONDS
            if timeout is None
            else timeout
        )
        self._owns_client = client is None
        self.client = client or httpx.Client(
            timeout=self.timeout,
            follow_redirects=True,
        )

    def close(self):
        if self._owns_client:
            self.client.close()

    def request_json(self, method, url, **kwargs):
        try:
            response = self.client.request(
                method,
                url,
                timeout=self.timeout,
                **kwargs,
            )
        except httpx.TimeoutException as exc:
            raise ProviderTimeoutError(
                f"{self.provider_name} request timed out"
            ) from exc
        except httpx.RequestError as exc:
            raise ProviderHTTPError(
                f"{self.provider_name} connection failed: {exc}"
            ) from exc

        remaining = response.headers.get("X-RateLimit-Remaining")
        retry_after = response.headers.get("Retry-After")

        if response.status_code == 429 or (
            response.status_code == 403
            and (remaining == "0" or retry_after is not None)
        ):
            raise ProviderRateLimitError(
                f"{self.provider_name} rate limit exceeded",
                retry_after=retry_after,
            )

        if response.status_code >= 400:
            raise ProviderHTTPError(
                f"{self.provider_name} returned HTTP {response.status_code}",
                status_code=response.status_code,
            )

        try:
            return response.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderInvalidResponse(
                f"{self.provider_name} returned invalid JSON"
            ) from exc

    def get(self, url, params=None, headers=None):
        return self.request_json(
            "GET",
            url,
            params=params,
            headers=headers,
        )

    def post(self, url, json=None, params=None, headers=None):
        return self.request_json(
            "POST",
            url,
            json=json,
            params=params,
            headers=headers,
        )
