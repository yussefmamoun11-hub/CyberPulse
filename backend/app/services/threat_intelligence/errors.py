class ProviderError(Exception):
    """Base exception for threat intelligence providers."""


class ProviderTimeoutError(ProviderError):
    pass


class ProviderRateLimitError(ProviderError):
    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


class ProviderHTTPError(ProviderError):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class ProviderInvalidResponse(ProviderError):
    pass