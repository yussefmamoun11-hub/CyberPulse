"""HTTP client and typed error handling for the external NLP inference service."""
from __future__ import annotations

from typing import Any, Protocol

import httpx

from app.core.config import settings


class NLPServiceError(Exception):
    """Base class for safe-to-report NLP integration errors."""


class NLPServiceUnavailable(NLPServiceError):
    pass


class NLPServiceTimeout(NLPServiceError):
    pass


class NLPServiceInvalidResponse(NLPServiceError):
    pass


class NLPInferenceClient(Protocol):
    def infer(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send one inference request and return its JSON object."""


class HTTPNLPInferenceClient:
    def __init__(
        self,
        base_url: str | None = None,
        timeout: float | None = None,
        inference_path: str | None = None,
    ):
        self.base_url = (
            base_url if base_url is not None else settings.NLP_SERVICE_URL
        )
        self.timeout = (
            timeout
            if timeout is not None
            else settings.NLP_SERVICE_TIMEOUT_SECONDS
        )
        self.inference_path = (
            inference_path
            if inference_path is not None
            else settings.NLP_SERVICE_INFERENCE_PATH
        )

    def infer(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.base_url or not self.base_url.strip():
            raise NLPServiceUnavailable(
                "NLP inference service is not configured."
            )

        url = (
            self.base_url.rstrip("/")
            + "/"
            + self.inference_path.lstrip("/")
        )

        try:
            with httpx.Client(timeout=self.timeout) as client:
                response = client.post(url, json=payload)
        except httpx.TimeoutException as exc:
            raise NLPServiceTimeout(
                "NLP inference request timed out."
            ) from exc
        except httpx.RequestError as exc:
            raise NLPServiceUnavailable(
                "NLP inference service could not be reached."
            ) from exc

        if response.status_code in {408, 425, 429, 500, 502, 503, 504}:
            raise NLPServiceUnavailable(
                f"NLP inference service returned HTTP {response.status_code}."
            )

        if response.status_code >= 400:
            raise NLPServiceInvalidResponse(
                f"NLP inference request was rejected (HTTP {response.status_code})."
            )

        try:
            result = response.json()
        except (ValueError, UnicodeDecodeError) as exc:
            raise NLPServiceInvalidResponse(
                "NLP inference service returned invalid JSON."
            ) from exc

        if not isinstance(result, dict):
            raise NLPServiceInvalidResponse(
                "NLP inference response must be a JSON object."
            )

        return result


def get_nlp_inference_client() -> NLPInferenceClient:
    """FastAPI dependency; configuration is checked at inference time."""
    return HTTPNLPInferenceClient()
