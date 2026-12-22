from dependency_track_api_client.models import (
    Classifier,
    PortfolioMetrics,
    Project,
    ProjectMetrics,
)

from .factories import PROJECT_UUID, make_project, make_project_metrics


class TestProject:
    def test_parses_camel_case_payload(self):
        project = Project.model_validate(make_project(classifier="APPLICATION", isLatest=True, lastBomImport=5))

        assert project.uuid == PROJECT_UUID
        assert project.classifier == Classifier.APPLICATION
        assert project.is_latest is True
        assert project.last_bom_import == 5

    def test_keeps_unknown_fields(self):
        project = Project.model_validate(make_project(somethingNew="x"))

        assert project.to_payload()["somethingNew"] == "x"

    def test_to_payload_uses_aliases_and_skips_none(self):
        payload = Project(name="app", is_latest=True).to_payload()

        assert payload == {"name": "app", "isLatest": True, "tags": []}

    def test_can_be_built_with_snake_case_names(self):
        assert Project(name="app", swid_tag_id="x").to_payload()["swidTagId"] == "x"


class TestMetrics:
    def test_project_metrics(self):
        metrics = ProjectMetrics.model_validate(make_project_metrics())

        assert metrics.critical == 1
        assert metrics.vulnerable_components == 0

    def test_portfolio_metrics_extends_project_metrics(self):
        metrics = PortfolioMetrics.model_validate(make_project_metrics(projects=4, vulnerableProjects=2))

        assert metrics.projects == 4
        assert metrics.vulnerable_projects == 2
        assert metrics.components == 10
