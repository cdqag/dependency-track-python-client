import pytest

from dependency_track_api_client.exceptions import (
    DependencyTrackAuthenticationError,
    DependencyTrackConfigurationError,
    DependencyTrackConflictError,
    DependencyTrackError,
    DependencyTrackNotFoundError,
    DependencyTrackPermissionError,
    DependencyTrackRateLimitError,
    DependencyTrackTimeoutError,
)


def test_base_error_keeps_status_code_and_response():
    error = DependencyTrackError("boom", status_code=500, response={"detail": "x"})

    assert str(error) == "boom"
    assert error.status_code == 500
    assert error.response == {"detail": "x"}


def test_base_error_defaults():
    error = DependencyTrackError("boom")

    assert error.status_code is None
    assert error.response is None


@pytest.mark.parametrize("exception_class", [
    DependencyTrackAuthenticationError,
    DependencyTrackConflictError,
    DependencyTrackNotFoundError,
    DependencyTrackPermissionError,
    DependencyTrackRateLimitError,
    DependencyTrackTimeoutError,
])
def test_specific_errors_derive_from_base(exception_class):
    assert issubclass(exception_class, DependencyTrackError)


def test_configuration_error_has_no_status_code():
    error = DependencyTrackConfigurationError("missing")

    assert isinstance(error, DependencyTrackError)
    assert error.status_code is None
