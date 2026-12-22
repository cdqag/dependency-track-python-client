import pytest

from dependency_track_api_client import DependencyTrackApiClient

from .factories import API_KEY, BASE_API_URL


@pytest.fixture
def client():
    with DependencyTrackApiClient(base_api_url=BASE_API_URL, api_key=API_KEY) as dt_client:
        yield dt_client
