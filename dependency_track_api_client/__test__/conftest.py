import pytest

from .factories import API_KEY, BASE_URL
from dependency_track_api_client.DependencyTrackClient import DependencyTrackClient


@pytest.fixture
def client():
    with DependencyTrackClient(base_url=BASE_URL, api_key=API_KEY) as dt_client:
        yield dt_client
