"""HTTP client for CyberPulse Day 3 NLP intelligence endpoints."""
from __future__ import annotations

from typing import Any

import httpx

from app.core.config import settings
from app.services.nlp_client import (
    NLPServiceInvalidResponse,
    NLPServiceTimeout,
    NLPServiceUnavailable,
)


class NLPDay3Client:
    def __init__(
        self,
        base_url: str | None = None,
        timeout: float | None = None,
    ):
        self.base_url = (
            base_url if base_url is not None else settings.NLP_SERVICE_URL
        )
        self.timeout = (
            timeout
            if timeout is not None
            else settings.NLP_SERVICE_TIMEOUT_SECONDS
        )

    def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.base_url or not self.base_url.strip():
            raise NLPServiceUnavailable("NLP service is not configured.")

        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")

        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, json=payload)
        except httpx.TimeoutException as exc:
            raise NLPServiceTimeout("NLP Day 3 request timed out.") from exc
        except httpx.RequestError as exc:
            raise NLPServiceUnavailable(
                "NLP Day 3 service could not be reached."
            ) from exc

        if response.status_code >= 500:
            raise NLPServiceUnavailable(
                f"NLP Day 3 service returned HTTP {response.status_code}."
            )

        if response.status_code >= 400:
            raise NLPServiceInvalidResponse(
                f"NLP Day 3 request rejected (HTTP {response.status_code})."
            )

        try:
            result = response.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise NLPServiceInvalidResponse(
                "NLP Day 3 returned invalid JSON."
            ) from exc

        if not isinstance(result, dict):
            raise NLPServiceInvalidResponse(
                "NLP Day 3 response must be a JSON object."
            )

        return result


def get_nlp_day3_client() -> NLPDay3Client:
    return NLPDay3Client()
