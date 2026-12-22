import pytest

from dependency_track_api_client import DependencyTrackApiClient

from .factories import API_KEY, BASE_URL


@pytest.fixture
def client():
    with DependencyTrackApiClient(base_url=BASE_URL, api_key=API_KEY) as dt_client:
        yield dt_client
