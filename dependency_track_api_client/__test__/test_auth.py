import httpx

from dependency_track_api_client.auth import DependencyTrackAuth

URL = "https://dt.example/api/anything"


def test_sets_api_key_header(respx_mock):
    route = respx_mock.get(URL).mock(return_value=httpx.Response(200, json={}))

    httpx.get(URL, auth=DependencyTrackAuth("secret"))

    assert route.calls.last.request.headers["X-Api-Key"] == "secret"
    assert "Authorization" not in route.calls.last.request.headers
