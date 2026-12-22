from collections.abc import Generator

import httpx


class DependencyTrackAuth(httpx.Auth):
    """
    Authenticates requests with a Dependency-Track API key (`X-Api-Key` header).

    API keys are long-lived, so there is no token to fetch or refresh.
    """

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["X-Api-Key"] = self._api_key
        yield request
