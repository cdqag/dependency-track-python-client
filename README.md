# dependency-track-api-client

[![License](https://img.shields.io/github/license/cdqag/dependency-track-python-client)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![uv](https://img.shields.io/badge/packaged%20with-uv-de5fe9?logo=uv&logoColor=white)](https://docs.astral.sh/uv/)
[![Typed with pydantic](https://img.shields.io/badge/models-pydantic%20v2-e92063?logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![Issues](https://img.shields.io/github/issues/cdqag/dependency-track-python-client)](https://github.com/cdqag/dependency-track-python-client/issues)
[![Last commit](https://img.shields.io/github/last-commit/cdqag/dependency-track-python-client)](https://github.com/cdqag/dependency-track-python-client/commits)

Unofficial [Dependency-Track](https://dependencytrack.org/) REST API Client for Python >= 3.12.

## Install

```console
uv add dependency-track-api-client
```

## Authentication

`DependencyTrackAuth` (an `httpx.Auth`) sends the API key in the `X-Api-Key` header.
API keys do not expire, so there is no token refresh.

Ensure that the key has required permissions for operations you call (e.g. `VIEW_PORTFOLIO`, `BOM_UPLOAD`, `PORTFOLIO_MANAGEMENT`, `VULNERABILITY_ANALYSIS`).

## Usage

```python
from dependency_track_api_client import AnalysisState, DependencyTrackApiClient, Project

with DependencyTrackApiClient(base_api_url="https://dtrack.example.org/api", api_key="odt_...") as dt:
    # Projects
    project = dt.lookup_project("my-app", "1.0.0")
    projects = dt.get_projects(name="my-")                      # follows pagination
    dt.create_project(Project(name="my-app", version="2.0.0", classifier="APPLICATION"))

    # BOM upload (async): wait for the server to process it
    upload = dt.upload_bom(
        open("bom.json", "rb").read(),
        project_name="my-app", project_version="2.0.0", auto_create=True,
    )
    dt.wait_for_token(upload.token)

    # Findings, auditing, metrics
    findings = dt.get_findings(project.uuid)
    dt.update_analysis(component_uuid, vulnerability_uuid, AnalysisState.NOT_AFFECTED, comment="not reachable")
    metrics = dt.get_project_metrics(project.uuid)
```

Constructor arguments: `api_key`, and optionally `base_api_url` and `timeout` (seconds, default `30.0`).

### Covered API areas

| Area | Methods |
|---|---|
| Server | `get_version` |
| Projects | `get_projects`, `get_projects_concise`, `get_projects_by_tag`, `get_project_children`, `get_project`, `lookup_project`, `get_latest_project`, `create_project`, `update_project`, `patch_project`, `delete_project(s)`, project properties |
| Components | `get_components`, `get_component`, `create_component`, `update_component`, `delete_component`, component properties |
| BOM | `upload_bom`, `export_bom`, `get_token_status`, `wait_for_token` |
| Findings / analysis | `get_findings`, `get_all_findings`, `export_findings`, `analyze_project`, `get_analysis`, `update_analysis` |
| Policy violations | `get_violations`, `get_project_violations`, `get_component_violations`, `get_violation_analysis`, `update_violation_analysis` |
| Vulnerabilities | `get_vulnerability`, `get_vulnerability_by_uuid`, `get_component_vulnerabilities`, `get_affected_projects` |
| Metrics | portfolio / project / component: current, history (`days`), since (`date`), refresh; `get_vulnerability_metrics` |
| Tags | `get_tags`, `create_tags`, `delete_tags`, `get_tagged_projects`, `tag_projects`, `untag_projects` |

Not covered (admin and rarely used areas): users, teams, permissions, LDAP/OIDC, notifications,
repositories, config properties, policy and license management, services, VEX, internal
vulnerability management. Deprecated operations are skipped.

Note that Dependency-Track uses `PUT` to **create** and `POST` to **update**; the client hides this.

Models are pydantic (snake_case in Python, camelCase on the wire). Unknown fields returned by the
server are preserved, so `update_project(Project.model_validate(...))` round trips do not lose data.

## Errors

All exceptions derive from `DependencyTrackError` (`.status_code`, `.response` with the RFC 9457
problem details when the server sent one):

| Exception | Raised when |
|---|---|
| `DependencyTrackConfigurationError` | API key is missing |
| `DependencyTrackAuthenticationError` | HTTP 401 |
| `DependencyTrackPermissionError` | HTTP 403 (missing permission or no project access) |
| `DependencyTrackNotFoundError` | HTTP 404 |
| `DependencyTrackConflictError` | HTTP 409 |
| `DependencyTrackRateLimitError` | HTTP 429 |
| `DependencyTrackTimeoutError` | HTTP 504, a client-side timeout, or `wait_for_token` timing out |
| `DependencyTrackError` | any other HTTP or transport error |

Responses with `X-API-Deprecated: true` are logged as a warning.

## Development

See [DEVELOPMENT.md](DEVELOPMENT.md) for setup (uv) and how to run the tests.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. For major changes, please open an issue first to discuss what you would like to change.

## Support

If you encounter any problems or have questions, please [open an issue](https://github.com/cdqag/dependency-track-python-client/issues) on GitHub.

## About Creator

![CDQ Logo](https://www.cdq.com/themes/custom/gavias_nonid/logo.svg)

This project has been created and is maintained by [CDQ - Data Quality Solutions &amp; Services for Master Data](https://www.cdq.com/).

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.
