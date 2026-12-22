from typing import Optional


class DependencyTrackError(Exception):
    """Base exception for Dependency-Track API errors."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        response: Optional[dict] = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.response = response


class DependencyTrackConfigurationError(DependencyTrackError):
    """Configuration error (missing API key)."""

    def __init__(self, message: str):
        super().__init__(message)


class DependencyTrackAuthenticationError(DependencyTrackError):
    """Authentication error (missing or invalid API key, HTTP 401)."""

    pass


class DependencyTrackPermissionError(DependencyTrackError):
    """Missing permission or no access to the project (HTTP 403)."""

    pass


class DependencyTrackNotFoundError(DependencyTrackError):
    """Requested resource does not exist (HTTP 404)."""

    pass


class DependencyTrackConflictError(DependencyTrackError):
    """Resource already exists or conflicts with existing state (HTTP 409)."""

    pass


class DependencyTrackRateLimitError(DependencyTrackError):
    """Rate limit exceeded (HTTP 429)."""

    pass


class DependencyTrackTimeoutError(DependencyTrackError):
    """Server aborted a slow request (HTTP 504) or a wait for a BOM token timed out."""

    pass
