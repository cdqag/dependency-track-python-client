# Development

## Requirements

- [uv](https://docs.astral.sh/uv/getting-started/installation/) (manages Python, the virtualenv and dependencies)
- Git

Python itself does not need to be installed by hand: `.python-version` pins 3.14 for development
and uv downloads it on demand. The library supports Python >= 3.12.

## Setup

```console
git clone git@github.com:cdqag/dependency-track-python-client.git
cd dependency-track-python-client
uv sync
```

`uv sync` creates `.venv/` and installs the package with the `dev` dependency group
(`pytest`, `pytest-cov`, `respx`).

## Running tests

```console
uv run pytest                                          # all tests
uv run pytest -k wait_for_token                        # tests matching a name
uv run pytest dependency_track_api_client/__test__/test_models.py   # one file
uv run pytest --cov=dependency_track_api_client            # with coverage
```

Tests must be fully offline: HTTP is mocked with [`respx`](https://lundberg.github.io/respx/)
and no real server or credentials are needed.

## Project layout

```
dependency_track_api_client/
  __init__.py                 # public exports
  DependencyTrackApiClient.py    # the client
  auth.py                     # X-Api-Key authentication (httpx.Auth)
  exceptions.py
  models.py                   # pydantic models and enums
  commons.py
  __test__/                   # tests (excluded from the built package)
    factories.py              # builders of raw API payloads, BASE_API_URL
    conftest.py               # `client` fixture
```

## Conventions

- HTTP via `httpx` (sync) only. Authentication lives in an `httpx.Auth` subclass.
- `_request` is the single place that maps HTTP status codes to exceptions. Do not leak `httpx`
  exceptions to callers.
- Public methods are thin wrappers over `_get`, `_post`, `_put`, `_patch`, `_delete`, `_paginate`
  and return models, not raw dicts, where a model exists.
- Library code logs through `logging.getLogger(__name__)` and never prints.
- New or changed behaviour needs a test; keep `README.md` in sync with the public API.
- Tests are grouped per concern (`TestConstructor`, `TestRequestErrors`, ...).
  Use relative imports for sibling test helpers (`pytest` runs with `--import-mode=importlib`).
- Never commit real credentials or internal hostnames. `*sandbox*` files are git-ignored scratch space.

## API reference

The client is based on the server's OpenAPI document, available at `<your server>/api/openapi.json`.
Dependency-Track uses `PUT` to create and `POST` to update resources.

## Building

```console
uv build
```
