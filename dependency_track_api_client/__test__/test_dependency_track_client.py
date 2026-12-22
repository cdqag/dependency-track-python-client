import json
from datetime import date

import httpx
import pytest

from dependency_track_api_client import (
    AnalysisState,
    BomFormat,
    BomVariant,
    Component,
    DependencyTrackApiClient,
    Project,
    ProjectProperty,
    ViolationAnalysisState,
)
from dependency_track_api_client.commons import REQ_PAGE_SIZE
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

from .factories import (
    API_KEY,
    BASE_API_URL,
    COMPONENT_UUID,
    PROJECT_UUID,
    TOKEN,
    VULN_UUID,
    make_component,
    make_finding,
    make_project,
    make_project_metrics,
    make_projects,
    make_vulnerability,
    url,
)


class TestConstructor:
    def test_raises_when_api_key_missing(self):
        with pytest.raises(DependencyTrackConfigurationError):
            DependencyTrackApiClient(base_api_url=BASE_API_URL, api_key="")

    def test_context_manager_closes_underlying_http_client(self):
        with DependencyTrackApiClient(base_api_url=BASE_API_URL, api_key=API_KEY) as dt_client:
            assert not dt_client._client.is_closed

        assert dt_client._client.is_closed

    def test_sends_api_key_header(self, client, respx_mock):
        route = respx_mock.get(url("/version")).mock(return_value=httpx.Response(200, json={"version": "5.2.3"}))

        client.get_version()

        assert route.calls.last.request.headers["X-Api-Key"] == API_KEY

    @pytest.mark.respx(assert_all_mocked=True)
    def test_requests_are_sent_to_custom_base_api_url(self, respx_mock):
        route = respx_mock.get("https://dt.example/api/version").mock(
            return_value=httpx.Response(200, json={"version": "5.2.3"})
        )

        with DependencyTrackApiClient(base_api_url="https://dt.example/api/", api_key=API_KEY) as dt_client:
            assert dt_client.get_version().version == "5.2.3"

        assert route.called


class TestRequestErrors:
    @pytest.mark.parametrize("status_code, exception_class", [
        (401, DependencyTrackAuthenticationError),
        (403, DependencyTrackPermissionError),
        (404, DependencyTrackNotFoundError),
        (409, DependencyTrackConflictError),
        (429, DependencyTrackRateLimitError),
        (504, DependencyTrackTimeoutError),
        (400, DependencyTrackError),
        (500, DependencyTrackError),
    ])
    def test_status_is_mapped_to_exception(self, client, respx_mock, status_code, exception_class):
        respx_mock.get(url(f"/v1/project/{PROJECT_UUID}")).mock(return_value=httpx.Response(status_code))

        with pytest.raises(exception_class) as exc_info:
            client.get_project(PROJECT_UUID)

        assert type(exc_info.value) is exception_class
        assert exc_info.value.status_code == status_code
        assert isinstance(exc_info.value.__cause__, httpx.HTTPStatusError)

    def test_problem_details_are_used_in_message_and_response(self, client, respx_mock):
        problem = {"title": "Forbidden", "detail": "Missing permission X", "status": 403}
        respx_mock.get(url(f"/v1/project/{PROJECT_UUID}")).mock(return_value=httpx.Response(403, json=problem))

        with pytest.raises(DependencyTrackPermissionError, match="Missing permission X") as exc_info:
            client.get_project(PROJECT_UUID)

        assert exc_info.value.response == problem

    def test_transport_timeout_does_not_leak_httpx(self, client, respx_mock):
        respx_mock.get(url("/version")).mock(side_effect=httpx.ReadTimeout("slow"))

        with pytest.raises(DependencyTrackTimeoutError):
            client.get_version()

    def test_transport_error_does_not_leak_httpx(self, client, respx_mock):
        respx_mock.get(url("/version")).mock(side_effect=httpx.ConnectError("down"))

        with pytest.raises(DependencyTrackError):
            client.get_version()

    def test_deprecated_header_is_logged(self, client, respx_mock, caplog):
        respx_mock.get(url("/version")).mock(
            return_value=httpx.Response(200, json={}, headers={"X-API-Deprecated": "true"})
        )

        with caplog.at_level("WARNING"):
            client.get_version()

        assert "deprecated" in caplog.text


class TestPagination:
    def test_follows_pages_until_short_page(self, client, respx_mock):
        route = respx_mock.get(url("/v1/project")).mock(side_effect=[
            httpx.Response(200, json=make_projects(REQ_PAGE_SIZE)),
            httpx.Response(200, json=make_projects(3, start=REQ_PAGE_SIZE)),
        ])

        projects = client.get_projects()

        assert len(projects) == REQ_PAGE_SIZE + 3
        assert [call.request.url.params["pageNumber"] for call in route.calls] == ["1", "2"]
        assert route.calls.last.request.url.params["pageSize"] == str(REQ_PAGE_SIZE)

    def test_single_short_page_makes_one_request(self, client, respx_mock):
        route = respx_mock.get(url("/v1/project")).mock(return_value=httpx.Response(200, json=make_projects(2)))

        assert len(client.get_projects()) == 2
        assert route.call_count == 1

    def test_empty_collection(self, client, respx_mock):
        respx_mock.get(url("/v1/project")).mock(return_value=httpx.Response(200, json=[]))

        assert client.get_projects() == []

    def test_filters_are_sent_and_none_values_dropped(self, client, respx_mock):
        route = respx_mock.get(url("/v1/project")).mock(return_value=httpx.Response(200, json=[]))

        client.get_projects(name="app", exclude_inactive=True)

        params = route.calls.last.request.url.params
        assert params["name"] == "app"
        assert params["excludeInactive"] == "true"


class TestProjects:
    def test_get_project(self, client, respx_mock):
        respx_mock.get(url(f"/v1/project/{PROJECT_UUID}")).mock(return_value=httpx.Response(200, json=make_project()))

        project = client.get_project(PROJECT_UUID)

        assert isinstance(project, Project)
        assert project.name == "my-app"

    def test_lookup_project_sends_name_and_version(self, client, respx_mock):
        route = respx_mock.get(url("/v1/project/lookup")).mock(return_value=httpx.Response(200, json=make_project()))

        client.lookup_project("my-app", "1.0.0")

        assert dict(route.calls.last.request.url.params) == {"name": "my-app", "version": "1.0.0"}

    def test_lookup_project_without_version(self, client, respx_mock):
        route = respx_mock.get(url("/v1/project/lookup")).mock(return_value=httpx.Response(200, json=make_project()))

        client.lookup_project("my-app")

        assert dict(route.calls.last.request.url.params) == {"name": "my-app"}

    def test_lookup_project_not_found(self, client, respx_mock):
        respx_mock.get(url("/v1/project/lookup")).mock(return_value=httpx.Response(404))

        with pytest.raises(DependencyTrackNotFoundError):
            client.lookup_project("nope")

    def test_create_project_uses_put(self, client, respx_mock):
        route = respx_mock.put(url("/v1/project")).mock(return_value=httpx.Response(201, json=make_project()))

        created = client.create_project(Project(name="my-app", version="1.0.0", classifier="APPLICATION"))

        assert json.loads(route.calls.last.request.content) == {
            "name": "my-app", "version": "1.0.0", "classifier": "APPLICATION", "tags": [],
        }
        assert created.uuid == PROJECT_UUID

    def test_update_project_uses_post(self, client, respx_mock):
        route = respx_mock.post(url("/v1/project")).mock(return_value=httpx.Response(200, json=make_project()))

        client.update_project(Project.model_validate(make_project(active=False)))

        assert json.loads(route.calls.last.request.content)["active"] is False

    def test_patch_project(self, client, respx_mock):
        route = respx_mock.patch(url(f"/v1/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, json=make_project(description="d"))
        )

        project = client.patch_project(PROJECT_UUID, {"description": "d"})

        assert json.loads(route.calls.last.request.content) == {"description": "d"}
        assert project.description == "d"

    def test_delete_project_handles_204(self, client, respx_mock):
        route = respx_mock.delete(url(f"/v1/project/{PROJECT_UUID}")).mock(return_value=httpx.Response(204))

        assert client.delete_project(PROJECT_UUID) is None
        assert route.called

    def test_delete_projects_posts_uuid_list(self, client, respx_mock):
        route = respx_mock.post(url("/v1/project/batchDelete")).mock(return_value=httpx.Response(204))

        client.delete_projects([PROJECT_UUID])

        assert json.loads(route.calls.last.request.content) == [PROJECT_UUID]

    def test_delete_project_property_sends_body(self, client, respx_mock):
        route = respx_mock.delete(url(f"/v1/project/{PROJECT_UUID}/property")).mock(return_value=httpx.Response(204))

        client.delete_project_property(PROJECT_UUID, "g", "p")

        assert json.loads(route.calls.last.request.content) == {"groupName": "g", "propertyName": "p"}

    def test_create_project_property(self, client, respx_mock):
        body = {"groupName": "g", "propertyName": "p", "propertyType": "STRING", "propertyValue": "v"}
        route = respx_mock.put(url(f"/v1/project/{PROJECT_UUID}/property")).mock(
            return_value=httpx.Response(201, json=body)
        )

        prop = client.create_project_property(PROJECT_UUID, ProjectProperty(group_name="g", property_name="p", property_value="v"))

        assert json.loads(route.calls.last.request.content) == body
        assert prop.property_value == "v"


class TestComponents:
    def test_get_components_paginates(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/component/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, json=[make_component()])
        )

        components = client.get_components(PROJECT_UUID, only_direct=True)

        assert components[0].purl.startswith("pkg:maven/")
        assert route.calls.last.request.url.params["onlyDirect"] == "true"

    def test_create_component(self, client, respx_mock):
        route = respx_mock.put(url(f"/v1/component/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(201, json=make_component())
        )

        created = client.create_component(PROJECT_UUID, Component(name="log4j-core", version="2.14.0"))

        assert json.loads(route.calls.last.request.content)["name"] == "log4j-core"
        assert created.uuid == COMPONENT_UUID

    def test_delete_component(self, client, respx_mock):
        route = respx_mock.delete(url(f"/v1/component/{COMPONENT_UUID}")).mock(return_value=httpx.Response(204))

        client.delete_component(COMPONENT_UUID)

        assert route.called


class TestBom:
    def test_upload_requires_project_identification(self, client):
        with pytest.raises(ValueError):
            client.upload_bom({"bomFormat": "CycloneDX"})

        with pytest.raises(ValueError):
            client.upload_bom({"bomFormat": "CycloneDX"}, project_name="only-name")

    def test_upload_by_name_and_version_sends_multipart(self, client, respx_mock):
        route = respx_mock.post(url("/v1/bom")).mock(
            return_value=httpx.Response(200, json={"token": TOKEN, "projectUuid": PROJECT_UUID})
        )

        result = client.upload_bom(
            {"bomFormat": "CycloneDX"},
            project_name="my-app",
            project_version="1.0.0",
            auto_create=True,
            project_tags=["a", "b"],
        )

        request = route.calls.last.request
        body = request.content.decode()
        assert request.headers["Content-Type"].startswith("multipart/form-data")
        assert 'name="projectName"' in body and "my-app" in body
        assert 'name="autoCreate"' in body and "true" in body
        assert 'name="projectTags"' in body and "a,b" in body
        assert 'name="bom"' in body and "CycloneDX" in body
        assert 'name="project"' not in body
        assert result.token == TOKEN
        assert result.project_uuid == PROJECT_UUID

    def test_upload_by_uuid_accepts_bytes(self, client, respx_mock):
        route = respx_mock.post(url("/v1/bom")).mock(
            return_value=httpx.Response(200, json={"token": TOKEN, "projectUuid": PROJECT_UUID})
        )

        client.upload_bom(b'{"bomFormat":"CycloneDX"}', project_uuid=PROJECT_UUID)

        assert PROJECT_UUID in route.calls.last.request.content.decode()

    def test_export_bom_json(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/bom/cyclonedx/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, json={"bomFormat": "CycloneDX"})
        )

        bom = client.export_bom(PROJECT_UUID, variant=BomVariant.WITH_VULNERABILITIES)

        assert bom == {"bomFormat": "CycloneDX"}
        assert route.calls.last.request.url.params["variant"] == "withVulnerabilities"
        assert route.calls.last.request.url.params["format"] == "json"

    def test_export_bom_xml_returns_text(self, client, respx_mock):
        respx_mock.get(url(f"/v1/bom/cyclonedx/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, text="<bom/>")
        )

        assert client.export_bom(PROJECT_UUID, format=BomFormat.XML) == "<bom/>"


class TestWaitForToken:
    @pytest.fixture(autouse=True)
    def no_sleep(self, monkeypatch):
        self.sleeps = []
        monkeypatch.setattr("time.sleep", self.sleeps.append)

    def test_polls_until_processing_done(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/event/token/{TOKEN}")).mock(side_effect=[
            httpx.Response(200, json={"processing": True, "status": "RUNNING"}),
            httpx.Response(200, json={"processing": False, "status": "COMPLETED"}),
        ])

        status = client.wait_for_token(TOKEN, interval=1.0)

        assert status.status == "COMPLETED"
        assert route.call_count == 2
        assert self.sleeps == [1.0]

    def test_raises_when_processing_failed(self, client, respx_mock):
        respx_mock.get(url(f"/v1/event/token/{TOKEN}")).mock(
            return_value=httpx.Response(200, json={"processing": False, "status": "FAILED"})
        )

        with pytest.raises(DependencyTrackError, match="failed"):
            client.wait_for_token(TOKEN)

    def test_raises_on_timeout(self, client, respx_mock):
        respx_mock.get(url(f"/v1/event/token/{TOKEN}")).mock(
            return_value=httpx.Response(200, json={"processing": True, "status": "RUNNING"})
        )

        with pytest.raises(DependencyTrackTimeoutError):
            client.wait_for_token(TOKEN, timeout=0.0, interval=1.0)


class TestFindings:
    def test_get_findings(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/finding/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, json=[make_finding()])
        )

        findings = client.get_findings(PROJECT_UUID, suppressed=True, source="NVD")

        assert findings[0].vulnerability["vulnId"] == "CVE-2021-44228"
        params = route.calls.last.request.url.params
        assert params["suppressed"] == "true"
        assert params["source"] == "NVD"

    def test_get_all_findings_filters(self, client, respx_mock):
        route = respx_mock.get(url("/v1/finding")).mock(return_value=httpx.Response(200, json=[]))

        client.get_all_findings(severity="CRITICAL", is_kev=True)

        params = route.calls.last.request.url.params
        assert params["severity"] == "CRITICAL"
        assert params["isKev"] == "true"
        assert "analysisStatus" not in params

    def test_analyze_project(self, client, respx_mock):
        respx_mock.post(url(f"/v1/finding/project/{PROJECT_UUID}/analyze")).mock(
            return_value=httpx.Response(200, json={"token": TOKEN, "projectUuid": PROJECT_UUID})
        )

        assert client.analyze_project(PROJECT_UUID).token == TOKEN


class TestAnalysis:
    def test_get_analysis(self, client, respx_mock):
        route = respx_mock.get(url("/v1/analysis")).mock(return_value=httpx.Response(
            200, json={"analysisState": "FALSE_POSITIVE", "isSuppressed": True, "analysisComments": [{"comment": "c"}]}
        ))

        analysis = client.get_analysis(COMPONENT_UUID, VULN_UUID, project_uuid=PROJECT_UUID)

        assert analysis.analysis_state == AnalysisState.FALSE_POSITIVE
        assert analysis.is_suppressed
        assert analysis.analysis_comments[0].comment == "c"
        assert dict(route.calls.last.request.url.params) == {
            "project": PROJECT_UUID, "component": COMPONENT_UUID, "vulnerability": VULN_UUID,
        }

    def test_update_analysis_uses_put_and_drops_unset(self, client, respx_mock):
        route = respx_mock.put(url("/v1/analysis")).mock(
            return_value=httpx.Response(200, json={"analysisState": "NOT_AFFECTED", "isSuppressed": True})
        )

        client.update_analysis(COMPONENT_UUID, VULN_UUID, AnalysisState.NOT_AFFECTED, comment="ok", suppressed=True)

        assert json.loads(route.calls.last.request.content) == {
            "component": COMPONENT_UUID,
            "vulnerability": VULN_UUID,
            "analysisState": "NOT_AFFECTED",
            "comment": "ok",
            "isSuppressed": True,
        }

    def test_update_violation_analysis(self, client, respx_mock):
        route = respx_mock.put(url("/v1/violation/analysis")).mock(
            return_value=httpx.Response(200, json={"analysisState": "APPROVED", "isSuppressed": False})
        )

        result = client.update_violation_analysis(COMPONENT_UUID, VULN_UUID, ViolationAnalysisState.APPROVED)

        assert json.loads(route.calls.last.request.content)["policyViolation"] == VULN_UUID
        assert result.analysis_state == ViolationAnalysisState.APPROVED


class TestViolations:
    def test_get_project_violations(self, client, respx_mock):
        respx_mock.get(url(f"/v1/violation/project/{PROJECT_UUID}")).mock(
            return_value=httpx.Response(200, json=[{"uuid": VULN_UUID, "type": "LICENSE"}])
        )

        violations = client.get_project_violations(PROJECT_UUID)

        assert violations[0].type == "LICENSE"


class TestVulnerabilities:
    def test_get_vulnerability(self, client, respx_mock):
        respx_mock.get(url("/v1/vulnerability/source/NVD/vuln/CVE-2021-44228")).mock(
            return_value=httpx.Response(200, json=make_vulnerability())
        )

        vulnerability = client.get_vulnerability("NVD", "CVE-2021-44228")

        assert vulnerability.severity == "CRITICAL"
        assert vulnerability.is_kev is True

    def test_get_affected_projects(self, client, respx_mock):
        respx_mock.get(url("/v1/vulnerability/source/NVD/vuln/CVE-1/projects")).mock(
            return_value=httpx.Response(200, json=[{"uuid": PROJECT_UUID, "name": "app", "affectedComponentUuids": [COMPONENT_UUID]}])
        )

        affected = client.get_affected_projects("NVD", "CVE-1")

        assert affected[0].affected_component_uuids == [COMPONENT_UUID]


class TestMetrics:
    def test_get_project_metrics(self, client, respx_mock):
        respx_mock.get(url(f"/v1/metrics/project/{PROJECT_UUID}/current")).mock(
            return_value=httpx.Response(200, json=make_project_metrics())
        )

        assert client.get_project_metrics(PROJECT_UUID).critical == 1

    def test_since_accepts_date(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/metrics/project/{PROJECT_UUID}/since/20260131")).mock(
            return_value=httpx.Response(200, json=[make_project_metrics()])
        )

        assert len(client.get_project_metrics_since(PROJECT_UUID, date(2026, 1, 31))) == 1
        assert route.called

    def test_portfolio_since_accepts_string(self, client, respx_mock):
        route = respx_mock.get(url("/v1/metrics/portfolio/since/20260131")).mock(
            return_value=httpx.Response(200, json=[])
        )

        client.get_portfolio_metrics_since("20260131")

        assert route.called

    def test_portfolio_metrics(self, client, respx_mock):
        respx_mock.get(url("/v1/metrics/portfolio/current")).mock(
            return_value=httpx.Response(200, json=make_project_metrics(projects=7))
        )

        assert client.get_portfolio_metrics().projects == 7

    def test_refresh_handles_empty_body(self, client, respx_mock):
        route = respx_mock.get(url(f"/v1/metrics/project/{PROJECT_UUID}/refresh")).mock(return_value=httpx.Response(200))

        assert client.refresh_project_metrics(PROJECT_UUID) is None
        assert route.called


class TestTags:
    def test_get_tags(self, client, respx_mock):
        respx_mock.get(url("/v1/tag")).mock(
            return_value=httpx.Response(200, json=[{"name": "prod", "projectCount": 3}])
        )

        tags = client.get_tags()

        assert tags[0].name == "prod"
        assert tags[0].project_count == 3

    def test_tag_and_untag_projects(self, client, respx_mock):
        tag_route = respx_mock.post(url("/v1/tag/prod/project")).mock(return_value=httpx.Response(204))
        untag_route = respx_mock.delete(url("/v1/tag/prod/project")).mock(return_value=httpx.Response(204))

        client.tag_projects("prod", [PROJECT_UUID])
        client.untag_projects("prod", [PROJECT_UUID])

        assert json.loads(tag_route.calls.last.request.content) == [PROJECT_UUID]
        assert json.loads(untag_route.calls.last.request.content) == [PROJECT_UUID]

    def test_create_and_delete_tags(self, client, respx_mock):
        create_route = respx_mock.put(url("/v1/tag")).mock(return_value=httpx.Response(201))
        delete_route = respx_mock.delete(url("/v1/tag")).mock(return_value=httpx.Response(204))

        client.create_tags(["a"])
        client.delete_tags(["a"])

        assert json.loads(create_route.calls.last.request.content) == ["a"]
        assert json.loads(delete_route.calls.last.request.content) == ["a"]
