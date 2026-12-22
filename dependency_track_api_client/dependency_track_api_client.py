import json
import logging
import time
from collections.abc import Sequence
from datetime import date
from typing import Any

import httpx

from .auth import DependencyTrackAuth
from .commons import REQ_PAGE_SIZE
from .exceptions import (
    DependencyTrackAuthenticationError,
    DependencyTrackConfigurationError,
    DependencyTrackConflictError,
    DependencyTrackError,
    DependencyTrackNotFoundError,
    DependencyTrackPermissionError,
    DependencyTrackRateLimitError,
    DependencyTrackTimeoutError,
)
from .models import (
    AffectedProject,
    Analysis,
    AnalysisJustification,
    AnalysisResponse,
    AnalysisState,
    BomFormat,
    BomTokenStatus,
    BomUploadResponse,
    BomVariant,
    Component,
    ComponentProperty,
    ConciseProject,
    DependencyMetrics,
    Finding,
    PolicyViolation,
    PortfolioMetrics,
    Project,
    ProjectMetrics,
    ProjectProperty,
    ServerInfo,
    TagListItem,
    ViolationAnalysis,
    ViolationAnalysisState,
    Vulnerability,
    VulnerabilityMetrics,
)

logger = logging.getLogger(__name__)

_STATUS_EXCEPTIONS: dict[int, type[DependencyTrackError]] = {
    401: DependencyTrackAuthenticationError,
    403: DependencyTrackPermissionError,
    404: DependencyTrackNotFoundError,
    409: DependencyTrackConflictError,
    429: DependencyTrackRateLimitError,
    504: DependencyTrackTimeoutError,
}


def _bool(value: bool) -> str:
    return "true" if value else "false"


def _date_path(value: date | str) -> str:
    return value.strftime("%Y%m%d") if isinstance(value, date) else value


class DependencyTrackApiClient:
    def __init__(
        self,
        base_api_url: str,
        api_key: str,
        timeout: float = 30.0,
    ):
        self.timeout = timeout
        _base_api_url = base_api_url.rstrip("/")

        if not api_key:
            raise DependencyTrackConfigurationError("Dependency-Track API key is missing.")

        auth = DependencyTrackAuth(api_key)
        self._client = httpx.Client(base_url=_base_api_url, auth=auth, timeout=timeout)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    """
    Close the HTTP client
    """
    def close(self):
        self._client.close()

    """
    Send a REST API request. This is the single place that maps HTTP errors to exceptions.
    """
    def _request(
        self,
        method: str,
        endpoint: str,
        params: dict | None = None,
        payload: Any | None = None,
        data: dict | None = None,
        files: dict | None = None,
    ) -> httpx.Response:
        logger.debug("Dependency-Track API: %s %s", method, endpoint)

        try:
            response = self._client.request(
                method=method,
                url=endpoint,
                headers={"Accept": "application/json"},
                params={k: v for k, v in (params or {}).items() if v is not None},
                json=payload,
                data=data,
                files=files,
            )
        except httpx.TimeoutException as e:
            raise DependencyTrackTimeoutError(f"Request timed out: {method} {endpoint}") from e
        except httpx.RequestError as e:
            raise DependencyTrackError(f"Request failed: {e}") from e

        if response.headers.get("X-API-Deprecated", "").lower() == "true":
            logger.warning("Dependency-Track API: %s %s is deprecated", method, endpoint)

        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            status_code = e.response.status_code
            problem = self._problem(e.response)
            message = problem.get("detail") or problem.get("title") or str(e)
            exception_class = _STATUS_EXCEPTIONS.get(status_code, DependencyTrackError)

            raise exception_class(
                f"HTTP error {status_code} on {method} {endpoint}: {message}",
                status_code=status_code,
                response=problem or None,
            ) from e

        return response

    @staticmethod
    def _problem(response: httpx.Response) -> dict:
        try:
            body = response.json()
        except ValueError:
            return {}
        return body if isinstance(body, dict) else {}

    @staticmethod
    def _json(response: httpx.Response) -> Any:
        return response.json() if response.content else None

    """
    Perform a GET request
    """
    def _get(self, endpoint: str, params: dict | None = None) -> Any:
        return self._json(self._request("GET", endpoint, params=params))

    """
    Perform a POST request (in Dependency-Track: update an existing resource)
    """
    def _post(self, endpoint: str, payload: Any | None = None, params: dict | None = None) -> Any:
        return self._json(self._request("POST", endpoint, params=params, payload=payload))

    """
    Perform a PUT request (in Dependency-Track: create a new resource)
    """
    def _put(self, endpoint: str, payload: Any | None = None, params: dict | None = None) -> Any:
        return self._json(self._request("PUT", endpoint, params=params, payload=payload))

    """
    Perform a PATCH request (partial update)
    """
    def _patch(self, endpoint: str, payload: Any) -> Any:
        return self._json(self._request("PATCH", endpoint, payload=payload))

    """
    Perform a DELETE request
    """
    def _delete(self, endpoint: str, payload: Any | None = None) -> Any:
        return self._json(self._request("DELETE", endpoint, payload=payload))

    """
    Fetch all pages of a collection endpoint. Stops on the first short page, so it does not
    depend on `X-Total-Count` (which can be only a lower bound).
    """
    def _paginate(self, endpoint: str, params: dict | None = None) -> list[dict]:
        items: list[dict] = []
        page = 1

        while True:
            page_items = self._get(endpoint, params={
                **(params or {}),
                "pageNumber": page,
                "pageSize": REQ_PAGE_SIZE,
            })
            items.extend(page_items)

            if len(page_items) < REQ_PAGE_SIZE:
                break
            page += 1

        return items

    """
    Get version and build information of the Dependency-Track server.
    """
    def get_version(self) -> ServerInfo:
        return ServerInfo.model_validate(self._get("/version"))

    # ---- Projects ----

    """
    Get list of all projects, optionally filtered by (partial) name.
    """
    def get_projects(
        self,
        name: str | None = None,
        exclude_inactive: bool = False,
        only_root: bool = False,
    ) -> list[Project]:
        items = self._paginate("/v1/project", params={
            "name": name,
            "excludeInactive": _bool(exclude_inactive),
            "onlyRoot": _bool(only_root),
        })
        return [Project.model_validate(item) for item in items]

    """
    Get list of projects in the lightweight format, with optional filters.
    """
    def get_projects_concise(
        self,
        name: str | None = None,
        version: str | None = None,
        classifier: str | None = None,
        tag: str | None = None,
        team: str | None = None,
        active: bool | None = None,
        only_root: bool = False,
        include_metrics: bool = False,
    ) -> list[ConciseProject]:
        items = self._paginate("/v1/project/concise", params={
            "name": name,
            "version": version,
            "classifier": classifier,
            "tag": tag,
            "team": team,
            "active": None if active is None else _bool(active),
            "onlyRoot": _bool(only_root),
            "includeMetrics": _bool(include_metrics),
        })
        return [ConciseProject.model_validate(item) for item in items]

    """
    Get list of projects having the given tag.
    """
    def get_projects_by_tag(self, tag: str, exclude_inactive: bool = False) -> list[Project]:
        items = self._paginate(f"/v1/project/tag/{tag}", params={
            "excludeInactive": _bool(exclude_inactive),
        })
        return [Project.model_validate(item) for item in items]

    """
    Get direct children of a project.
    """
    def get_project_children(self, project_uuid: str, exclude_inactive: bool = False) -> list[Project]:
        items = self._paginate(f"/v1/project/{project_uuid}/children", params={
            "excludeInactive": _bool(exclude_inactive),
        })
        return [Project.model_validate(item) for item in items]

    """
    Get a project by UUID.
    """
    def get_project(self, project_uuid: str) -> Project:
        return Project.model_validate(self._get(f"/v1/project/{project_uuid}"))

    """
    Get a project by name and version. Without version, the project without version is returned.
    Raises DependencyTrackNotFoundError when there is no such project.
    """
    def lookup_project(self, name: str, version: str | None = None) -> Project:
        return Project.model_validate(self._get("/v1/project/lookup", params={
            "name": name,
            "version": version,
        }))

    """
    Get the latest version of a project by its name.
    """
    def get_latest_project(self, name: str) -> Project:
        return Project.model_validate(self._get(f"/v1/project/latest/{name}"))

    """
    Create a new project.
    """
    def create_project(self, project: Project) -> Project:
        return Project.model_validate(self._put("/v1/project", payload=project.to_payload()))

    """
    Update an existing project (the project's `uuid` must be set).
    """
    def update_project(self, project: Project) -> Project:
        return Project.model_validate(self._post("/v1/project", payload=project.to_payload()))

    """
    Partially update a project; only the given (camelCase API) fields are changed.
    """
    def patch_project(self, project_uuid: str, fields: dict[str, Any]) -> Project:
        return Project.model_validate(self._patch(f"/v1/project/{project_uuid}", payload=fields))

    """
    Delete a project together with all its data.
    """
    def delete_project(self, project_uuid: str) -> None:
        self._delete(f"/v1/project/{project_uuid}")

    """
    Delete multiple projects at once.
    """
    def delete_projects(self, project_uuids: Sequence[str]) -> None:
        self._post("/v1/project/batchDelete", payload=list(project_uuids))

    """
    Get all properties of a project.
    """
    def get_project_properties(self, project_uuid: str) -> list[ProjectProperty]:
        data = self._get(f"/v1/project/{project_uuid}/property")
        return [ProjectProperty.model_validate(item) for item in data]

    """
    Create a project property.
    """
    def create_project_property(self, project_uuid: str, prop: ProjectProperty) -> ProjectProperty:
        return ProjectProperty.model_validate(
            self._put(f"/v1/project/{project_uuid}/property", payload=prop.to_payload())
        )

    """
    Update the value of an existing project property.
    """
    def update_project_property(self, project_uuid: str, prop: ProjectProperty) -> ProjectProperty:
        return ProjectProperty.model_validate(
            self._post(f"/v1/project/{project_uuid}/property", payload=prop.to_payload())
        )

    """
    Delete a project property.
    """
    def delete_project_property(self, project_uuid: str, group_name: str, property_name: str) -> None:
        self._delete(f"/v1/project/{project_uuid}/property", payload={
            "groupName": group_name,
            "propertyName": property_name,
        })

    # ---- Components ----

    """
    Get all components of a project.
    """
    def get_components(
        self,
        project_uuid: str,
        only_outdated: bool = False,
        only_direct: bool = False,
    ) -> list[Component]:
        items = self._paginate(f"/v1/component/project/{project_uuid}", params={
            "onlyOutdated": _bool(only_outdated),
            "onlyDirect": _bool(only_direct),
        })
        return [Component.model_validate(item) for item in items]

    """
    Get a component by UUID.
    """
    def get_component(self, component_uuid: str) -> Component:
        return Component.model_validate(self._get(f"/v1/component/{component_uuid}"))

    """
    Create a component in a project.
    """
    def create_component(self, project_uuid: str, component: Component) -> Component:
        return Component.model_validate(
            self._put(f"/v1/component/project/{project_uuid}", payload=component.to_payload())
        )

    """
    Update an existing component (the component's `uuid` must be set).
    """
    def update_component(self, component: Component) -> Component:
        return Component.model_validate(self._post("/v1/component", payload=component.to_payload()))

    """
    Delete a component.
    """
    def delete_component(self, component_uuid: str) -> None:
        self._delete(f"/v1/component/{component_uuid}")

    """
    Get all properties of a component.
    """
    def get_component_properties(self, component_uuid: str) -> list[ComponentProperty]:
        data = self._get(f"/v1/component/{component_uuid}/property")
        return [ComponentProperty.model_validate(item) for item in data]

    """
    Create a component property.
    """
    def create_component_property(self, component_uuid: str, prop: ComponentProperty) -> ComponentProperty:
        return ComponentProperty.model_validate(
            self._put(f"/v1/component/{component_uuid}/property", payload=prop.to_payload())
        )

    """
    Delete a component property.
    """
    def delete_component_property(self, component_uuid: str, property_uuid: str) -> None:
        self._delete(f"/v1/component/{component_uuid}/property/{property_uuid}")

    # ---- BOM ----

    """
    Upload a CycloneDX BOM (bytes, JSON/XML text or an already parsed JSON dict).
    Identify the target project either by `project_uuid` or by `project_name` + `project_version`.
    Processing is asynchronous: use `wait_for_token` with the returned token.
    """
    def upload_bom(
        self,
        bom: bytes | str | dict,
        project_uuid: str | None = None,
        project_name: str | None = None,
        project_version: str | None = None,
        auto_create: bool = False,
        is_latest: bool = False,
        project_tags: Sequence[str] | None = None,
        parent_uuid: str | None = None,
        parent_name: str | None = None,
        parent_version: str | None = None,
    ) -> BomUploadResponse:
        if not project_uuid and not (project_name and project_version):
            raise ValueError("Either project_uuid or project_name and project_version is required.")

        if isinstance(bom, dict):
            bom = json.dumps(bom)
        if isinstance(bom, str):
            bom = bom.encode()

        form = {
            "project": project_uuid,
            "projectName": project_name,
            "projectVersion": project_version,
            "autoCreate": _bool(auto_create),
            "isLatest": _bool(is_latest),
            "projectTags": ",".join(project_tags) if project_tags else None,
            "parentUUID": parent_uuid,
            "parentName": parent_name,
            "parentVersion": parent_version,
        }
        response = self._request(
            "POST",
            "/v1/bom",
            data={k: v for k, v in form.items() if v is not None},
            files={"bom": ("bom", bom)},
        )
        return BomUploadResponse.model_validate(self._json(response))

    """
    Export a project's BOM as CycloneDX. Returns a dict for JSON, the raw text for XML.
    """
    def export_bom(
        self,
        project_uuid: str,
        variant: BomVariant = BomVariant.INVENTORY,
        format: BomFormat = BomFormat.JSON,
    ) -> dict | str:
        response = self._request("GET", f"/v1/bom/cyclonedx/project/{project_uuid}", params={
            "variant": variant.value,
            "format": format.value,
        })
        return response.json() if format == BomFormat.JSON else response.text

    """
    Check whether the asynchronous processing of a BOM upload / analysis is still running.
    """
    def get_token_status(self, token: str) -> BomTokenStatus:
        return BomTokenStatus.model_validate(self._get(f"/v1/event/token/{token}"))

    """
    Block until the processing of a token finished. Raises DependencyTrackError when the
    processing failed and DependencyTrackTimeoutError when it takes longer than `timeout` seconds.
    """
    def wait_for_token(self, token: str, timeout: float = 300.0, interval: float = 2.0) -> BomTokenStatus:
        deadline = time.monotonic() + timeout

        while True:
            status = self.get_token_status(token)

            if status.status == "FAILED":
                raise DependencyTrackError(f"Processing of token {token} failed")
            if not status.processing:
                return status
            if time.monotonic() + interval > deadline:
                raise DependencyTrackTimeoutError(f"Processing of token {token} did not finish in {timeout}s")

            time.sleep(interval)

    # ---- Findings ----

    """
    Get all findings (vulnerabilities on components) of a project.
    """
    def get_findings(
        self,
        project_uuid: str,
        suppressed: bool = False,
        source: str | None = None,
        search_text: str | None = None,
    ) -> list[Finding]:
        items = self._paginate(f"/v1/finding/project/{project_uuid}", params={
            "suppressed": _bool(suppressed),
            "source": source,
            "searchText": search_text,
        })
        return [Finding.model_validate(item) for item in items]

    """
    Get findings across all projects of the portfolio.
    """
    def get_all_findings(
        self,
        show_inactive: bool = False,
        show_suppressed: bool = False,
        severity: str | None = None,
        analysis_status: str | None = None,
        is_kev: bool | None = None,
    ) -> list[Finding]:
        items = self._paginate("/v1/finding", params={
            "showInactive": _bool(show_inactive),
            "showSuppressed": _bool(show_suppressed),
            "severity": severity,
            "analysisStatus": analysis_status,
            "isKev": None if is_kev is None else _bool(is_kev),
        })
        return [Finding.model_validate(item) for item in items]

    """
    Export the findings of a project in the Finding Packaging Format (FPF).
    """
    def export_findings(self, project_uuid: str) -> dict:
        return self._get(f"/v1/finding/project/{project_uuid}/export")

    """
    Trigger a vulnerability analysis of a project. Use `wait_for_token` with the returned token.
    """
    def analyze_project(self, project_uuid: str) -> BomUploadResponse:
        return BomUploadResponse.model_validate(self._post(f"/v1/finding/project/{project_uuid}/analyze"))

    # ---- Analysis (auditing of findings) ----

    """
    Get the analysis (audit trail) of a vulnerability on a component.
    """
    def get_analysis(self, component_uuid: str, vulnerability_uuid: str, project_uuid: str | None = None) -> Analysis:
        return Analysis.model_validate(self._get("/v1/analysis", params={
            "project": project_uuid,
            "component": component_uuid,
            "vulnerability": vulnerability_uuid,
        }))

    """
    Record an analysis decision (state, suppression, comment) for a vulnerability on a component.
    """
    def update_analysis(
        self,
        component_uuid: str,
        vulnerability_uuid: str,
        state: AnalysisState,
        project_uuid: str | None = None,
        justification: AnalysisJustification | None = None,
        response: AnalysisResponse | None = None,
        details: str | None = None,
        comment: str | None = None,
        suppressed: bool | None = None,
    ) -> Analysis:
        payload = {
            "project": project_uuid,
            "component": component_uuid,
            "vulnerability": vulnerability_uuid,
            "analysisState": state.value,
            "analysisJustification": justification.value if justification else None,
            "analysisResponse": response.value if response else None,
            "analysisDetails": details,
            "comment": comment,
            "isSuppressed": suppressed,
        }
        return Analysis.model_validate(
            self._put("/v1/analysis", payload={k: v for k, v in payload.items() if v is not None})
        )

    # ---- Policy violations ----

    """
    Get policy violations across the whole portfolio.
    """
    def get_violations(
        self,
        suppressed: bool = False,
        show_inactive: bool = False,
        violation_state: str | None = None,
        risk_type: str | None = None,
    ) -> list[PolicyViolation]:
        items = self._paginate("/v1/violation", params={
            "suppressed": _bool(suppressed),
            "showInactive": _bool(show_inactive),
            "violationState": violation_state,
            "riskType": risk_type,
        })
        return [PolicyViolation.model_validate(item) for item in items]

    """
    Get policy violations of a project.
    """
    def get_project_violations(self, project_uuid: str, suppressed: bool = False) -> list[PolicyViolation]:
        items = self._paginate(f"/v1/violation/project/{project_uuid}", params={
            "suppressed": _bool(suppressed),
        })
        return [PolicyViolation.model_validate(item) for item in items]

    """
    Get policy violations of a component.
    """
    def get_component_violations(self, component_uuid: str, suppressed: bool = False) -> list[PolicyViolation]:
        items = self._paginate(f"/v1/violation/component/{component_uuid}", params={
            "suppressed": _bool(suppressed),
        })
        return [PolicyViolation.model_validate(item) for item in items]

    """
    Get the analysis of a policy violation.
    """
    def get_violation_analysis(self, component_uuid: str, violation_uuid: str) -> ViolationAnalysis:
        return ViolationAnalysis.model_validate(self._get("/v1/violation/analysis", params={
            "component": component_uuid,
            "policyViolation": violation_uuid,
        }))

    """
    Record an analysis decision (state, suppression, comment) for a policy violation.
    """
    def update_violation_analysis(
        self,
        component_uuid: str,
        violation_uuid: str,
        state: ViolationAnalysisState,
        comment: str | None = None,
        suppressed: bool | None = None,
    ) -> ViolationAnalysis:
        payload = {
            "component": component_uuid,
            "policyViolation": violation_uuid,
            "analysisState": state.value,
            "comment": comment,
            "isSuppressed": suppressed,
        }
        return ViolationAnalysis.model_validate(
            self._put("/v1/violation/analysis", payload={k: v for k, v in payload.items() if v is not None})
        )

    # ---- Vulnerabilities ----

    """
    Get a vulnerability by source (e.g. NVD, GITHUB, OSV) and vulnerability ID (e.g. CVE-2024-1234).
    """
    def get_vulnerability(self, source: str, vuln_id: str) -> Vulnerability:
        return Vulnerability.model_validate(self._get(f"/v1/vulnerability/source/{source}/vuln/{vuln_id}"))

    """
    Get a vulnerability by UUID.
    """
    def get_vulnerability_by_uuid(self, vulnerability_uuid: str) -> Vulnerability:
        return Vulnerability.model_validate(self._get(f"/v1/vulnerability/{vulnerability_uuid}"))

    """
    Get vulnerabilities affecting a component.
    """
    def get_component_vulnerabilities(self, component_uuid: str, suppressed: bool = False) -> list[Vulnerability]:
        items = self._paginate(f"/v1/vulnerability/component/{component_uuid}", params={
            "suppressed": _bool(suppressed),
        })
        return [Vulnerability.model_validate(item) for item in items]

    """
    Get projects affected by a vulnerability.
    """
    def get_affected_projects(
        self,
        source: str,
        vuln_id: str,
        exclude_inactive: bool = False,
    ) -> list[AffectedProject]:
        items = self._paginate(f"/v1/vulnerability/source/{source}/vuln/{vuln_id}/projects", params={
            "excludeInactive": _bool(exclude_inactive),
        })
        return [AffectedProject.model_validate(item) for item in items]

    # ---- Metrics ----

    """
    Get current metrics of the whole portfolio.
    """
    def get_portfolio_metrics(self) -> PortfolioMetrics:
        return PortfolioMetrics.model_validate(self._get("/v1/metrics/portfolio/current"))

    """
    Get portfolio metrics of the last `days` days.
    """
    def get_portfolio_metrics_history(self, days: int) -> list[PortfolioMetrics]:
        data = self._get(f"/v1/metrics/portfolio/{days}/days")
        return [PortfolioMetrics.model_validate(item) for item in data]

    """
    Get portfolio metrics since a date (a `date` or a `YYYYMMDD` string).
    """
    def get_portfolio_metrics_since(self, since: date | str) -> list[PortfolioMetrics]:
        data = self._get(f"/v1/metrics/portfolio/since/{_date_path(since)}")
        return [PortfolioMetrics.model_validate(item) for item in data]

    """
    Request a recalculation of the portfolio metrics.
    """
    def refresh_portfolio_metrics(self) -> None:
        self._get("/v1/metrics/portfolio/refresh")

    """
    Get current metrics of a project.
    """
    def get_project_metrics(self, project_uuid: str) -> ProjectMetrics:
        return ProjectMetrics.model_validate(self._get(f"/v1/metrics/project/{project_uuid}/current"))

    """
    Get metrics of a project for the last `days` days.
    """
    def get_project_metrics_history(self, project_uuid: str, days: int) -> list[ProjectMetrics]:
        data = self._get(f"/v1/metrics/project/{project_uuid}/days/{days}")
        return [ProjectMetrics.model_validate(item) for item in data]

    """
    Get metrics of a project since a date (a `date` or a `YYYYMMDD` string).
    """
    def get_project_metrics_since(self, project_uuid: str, since: date | str) -> list[ProjectMetrics]:
        data = self._get(f"/v1/metrics/project/{project_uuid}/since/{_date_path(since)}")
        return [ProjectMetrics.model_validate(item) for item in data]

    """
    Request a recalculation of a project's metrics.
    """
    def refresh_project_metrics(self, project_uuid: str) -> None:
        self._get(f"/v1/metrics/project/{project_uuid}/refresh")

    """
    Get current metrics of a component.
    """
    def get_component_metrics(self, component_uuid: str) -> DependencyMetrics:
        return DependencyMetrics.model_validate(self._get(f"/v1/metrics/component/{component_uuid}/current"))

    """
    Get metrics of a component for the last `days` days.
    """
    def get_component_metrics_history(self, component_uuid: str, days: int) -> list[DependencyMetrics]:
        data = self._get(f"/v1/metrics/component/{component_uuid}/days/{days}")
        return [DependencyMetrics.model_validate(item) for item in data]

    """
    Request a recalculation of a component's metrics.
    """
    def refresh_component_metrics(self, component_uuid: str) -> None:
        self._get(f"/v1/metrics/component/{component_uuid}/refresh")

    """
    Get the number of known vulnerabilities per month.
    """
    def get_vulnerability_metrics(self) -> list[VulnerabilityMetrics]:
        data = self._get("/v1/metrics/vulnerability")
        return [VulnerabilityMetrics.model_validate(item) for item in data]

    # ---- Tags ----

    """
    Get all tags with usage counts.
    """
    def get_tags(self) -> list[TagListItem]:
        return [TagListItem.model_validate(item) for item in self._paginate("/v1/tag")]

    """
    Create tags.
    """
    def create_tags(self, names: Sequence[str]) -> None:
        self._put("/v1/tag", payload=list(names))

    """
    Delete tags.
    """
    def delete_tags(self, names: Sequence[str]) -> None:
        self._delete("/v1/tag", payload=list(names))

    """
    Get projects that have the given tag.
    """
    def get_tagged_projects(self, tag: str) -> list[dict]:
        return self._paginate(f"/v1/tag/{tag}/project")

    """
    Add a tag to projects.
    """
    def tag_projects(self, tag: str, project_uuids: Sequence[str]) -> None:
        self._post(f"/v1/tag/{tag}/project", payload=list(project_uuids))

    """
    Remove a tag from projects.
    """
    def untag_projects(self, tag: str, project_uuids: Sequence[str]) -> None:
        self._delete(f"/v1/tag/{tag}/project", payload=list(project_uuids))
