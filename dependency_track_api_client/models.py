from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


class DependencyTrackModel(BaseModel):
    """
    Base of all API models. Python names are snake_case, the wire format is camelCase.
    Unknown fields are kept (not dropped) so that read-modify-write round trips stay lossless.
    """

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="allow")

    def to_payload(self) -> dict[str, Any]:
        """Serialize to the JSON body expected by the API."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)


class Classifier(StrEnum):
    APPLICATION = "APPLICATION"
    FRAMEWORK = "FRAMEWORK"
    LIBRARY = "LIBRARY"
    CONTAINER = "CONTAINER"
    OPERATING_SYSTEM = "OPERATING_SYSTEM"
    DEVICE = "DEVICE"
    FIRMWARE = "FIRMWARE"
    FILE = "FILE"
    PLATFORM = "PLATFORM"
    DEVICE_DRIVER = "DEVICE_DRIVER"
    MACHINE_LEARNING_MODEL = "MACHINE_LEARNING_MODEL"
    DATA = "DATA"
    CRYPTOGRAPHIC_ASSET = "CRYPTOGRAPHIC_ASSET"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNASSIGNED = "UNASSIGNED"


class AnalysisState(StrEnum):
    EXPLOITABLE = "EXPLOITABLE"
    IN_TRIAGE = "IN_TRIAGE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    NOT_AFFECTED = "NOT_AFFECTED"
    RESOLVED = "RESOLVED"
    NOT_SET = "NOT_SET"


class AnalysisJustification(StrEnum):
    CODE_NOT_PRESENT = "CODE_NOT_PRESENT"
    CODE_NOT_REACHABLE = "CODE_NOT_REACHABLE"
    REQUIRES_CONFIGURATION = "REQUIRES_CONFIGURATION"
    REQUIRES_DEPENDENCY = "REQUIRES_DEPENDENCY"
    REQUIRES_ENVIRONMENT = "REQUIRES_ENVIRONMENT"
    PROTECTED_BY_COMPILER = "PROTECTED_BY_COMPILER"
    PROTECTED_AT_RUNTIME = "PROTECTED_AT_RUNTIME"
    PROTECTED_AT_PERIMETER = "PROTECTED_AT_PERIMETER"
    PROTECTED_BY_MITIGATING_CONTROL = "PROTECTED_BY_MITIGATING_CONTROL"
    NOT_SET = "NOT_SET"


class AnalysisResponse(StrEnum):
    CAN_NOT_FIX = "CAN_NOT_FIX"
    WILL_NOT_FIX = "WILL_NOT_FIX"
    UPDATE = "UPDATE"
    ROLLBACK = "ROLLBACK"
    WORKAROUND_AVAILABLE = "WORKAROUND_AVAILABLE"
    NOT_SET = "NOT_SET"


class ViolationAnalysisState(StrEnum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    NOT_SET = "NOT_SET"


class ViolationType(StrEnum):
    LICENSE = "LICENSE"
    SECURITY = "SECURITY"
    OPERATIONAL = "OPERATIONAL"


class PropertyType(StrEnum):
    BOOLEAN = "BOOLEAN"
    INTEGER = "INTEGER"
    NUMBER = "NUMBER"
    STRING = "STRING"
    TIMESTAMP = "TIMESTAMP"
    URL = "URL"
    UUID = "UUID"


class BomFormat(StrEnum):
    JSON = "json"
    XML = "xml"


class BomVariant(StrEnum):
    INVENTORY = "inventory"
    WITH_VULNERABILITIES = "withVulnerabilities"
    VDR = "vdr"


class BomProcessingStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Tag(DependencyTrackModel):
    name: str


class Comment(DependencyTrackModel):
    comment: str | None = None
    commenter: str | None = None
    timestamp: int | None = None


class ProjectMetrics(DependencyTrackModel):
    components: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unassigned: int = 0
    kev: int = 0
    vulnerabilities: int = 0
    vulnerable_components: int = 0
    suppressed: int = 0
    findings_total: int = 0
    findings_audited: int = 0
    findings_unaudited: int = 0
    policy_violations_total: int = 0
    policy_violations_fail: int = 0
    policy_violations_warn: int = 0
    policy_violations_info: int = 0
    policy_violations_audited: int = 0
    policy_violations_unaudited: int = 0
    inherited_risk_score: float = 0.0
    first_occurrence: int | None = None
    last_occurrence: int | None = None


class DependencyMetrics(DependencyTrackModel):
    """Metrics of a single component."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unassigned: int = 0
    kev: int = 0
    vulnerabilities: int = 0
    suppressed: int = 0
    findings_total: int = 0
    findings_audited: int = 0
    findings_unaudited: int = 0
    policy_violations_total: int = 0
    policy_violations_fail: int = 0
    policy_violations_warn: int = 0
    policy_violations_info: int = 0
    policy_violations_audited: int = 0
    policy_violations_unaudited: int = 0
    inherited_risk_score: float = 0.0
    first_occurrence: int | None = None
    last_occurrence: int | None = None


class PortfolioMetrics(ProjectMetrics):
    projects: int = 0
    vulnerable_projects: int = 0


class VulnerabilityMetrics(DependencyTrackModel):
    year: int | None = None
    month: int | None = None
    count: int = 0
    measured_at: int | None = None


class Project(DependencyTrackModel):
    """
    Used for both the full project (`/project/{uuid}`) and the list items of the
    project listings, so all fields except `name` are optional.
    """

    name: str
    uuid: str | None = None
    version: str | None = None
    group: str | None = None
    description: str | None = None
    classifier: Classifier | None = None
    active: bool | None = None
    is_latest: bool | None = None
    has_children: bool | None = None
    purl: str | None = None
    cpe: str | None = None
    swid_tag_id: str | None = None
    tags: list[Tag] = Field(default_factory=list)
    parent: dict[str, Any] | None = None
    metrics: ProjectMetrics | None = None
    last_bom_import: int | None = None
    last_bom_import_format: str | None = None
    last_inherited_risk_score: float | None = None
    inactive_since: int | None = None


class ConciseProject(DependencyTrackModel):
    name: str
    uuid: str
    version: str | None = None
    group: str | None = None
    classifier: Classifier | None = None
    active: bool = True
    is_latest: bool | None = None
    has_children: bool = False
    tags: list[Tag] = Field(default_factory=list)
    teams: list[dict[str, Any]] = Field(default_factory=list)
    metrics: dict[str, Any] | None = None
    last_bom_import: int | None = None
    last_risk_score: float | None = None


class ProjectProperty(DependencyTrackModel):
    group_name: str
    property_name: str
    property_type: PropertyType = PropertyType.STRING
    property_value: str | None = None
    description: str | None = None


class Component(DependencyTrackModel):
    name: str
    uuid: str | None = None
    version: str | None = None
    group: str | None = None
    classifier: Classifier | None = None
    purl: str | None = None
    cpe: str | None = None
    description: str | None = None
    license: str | None = None
    license_expression: str | None = None
    is_internal: bool | None = None
    sha1: str | None = None
    sha256: str | None = None
    md5: str | None = None
    project: dict[str, Any] | None = None
    metrics: DependencyMetrics | None = None
    last_inherited_risk_score: float | None = None


class ComponentProperty(DependencyTrackModel):
    property_name: str
    property_type: PropertyType = PropertyType.STRING
    uuid: str | None = None
    group_name: str | None = None
    property_value: str | None = None
    description: str | None = None


class Vulnerability(DependencyTrackModel):
    uuid: str
    vuln_id: str
    source: str
    friendly_vuln_id: str | None = None
    title: str | None = None
    description: str | None = None
    severity: Severity | None = None
    cvss_v2_base_score: float | None = None
    cvss_v3_base_score: float | None = None
    cvss_v4_score: float | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    is_kev: bool | None = None
    cwes: list[dict[str, Any]] = Field(default_factory=list)
    aliases: list[dict[str, Any]] = Field(default_factory=list)
    published: str | None = None
    updated: str | None = None


class AffectedProject(DependencyTrackModel):
    uuid: str
    name: str
    version: str | None = None
    active: bool | None = None
    affected_component_uuids: list[str] = Field(default_factory=list)


class Finding(DependencyTrackModel):
    """
    A vulnerability found on a component. The nested objects are kept as plain dicts
    because the API does not specify their shape.
    """

    component: dict[str, Any] = Field(default_factory=dict)
    vulnerability: dict[str, Any] = Field(default_factory=dict)
    analysis: dict[str, Any] = Field(default_factory=dict)
    attribution: dict[str, Any] = Field(default_factory=dict)
    matrix: str | None = None


class Analysis(DependencyTrackModel):
    """Audit trail of a finding (vulnerability on a component)."""

    analysis_state: AnalysisState = AnalysisState.NOT_SET
    is_suppressed: bool = False
    analysis_justification: AnalysisJustification | None = None
    analysis_response: AnalysisResponse | None = None
    analysis_details: str | None = None
    analysis_comments: list[Comment] = Field(default_factory=list)


class PolicyViolation(DependencyTrackModel):
    uuid: str
    type: ViolationType | None = None
    text: str | None = None
    timestamp: int | None = None
    component: dict[str, Any] | None = None
    project: dict[str, Any] | None = None
    policy_condition: dict[str, Any] | None = None
    analysis: dict[str, Any] | None = None


class ViolationAnalysis(DependencyTrackModel):
    analysis_state: ViolationAnalysisState = ViolationAnalysisState.NOT_SET
    is_suppressed: bool = False
    analysis_comments: list[Comment] = Field(default_factory=list)


class BomUploadResponse(DependencyTrackModel):
    """Result of a BOM upload or an analysis trigger. `token` identifies the async processing."""

    token: str
    project_uuid: str


class BomTokenStatus(DependencyTrackModel):
    processing: bool
    status: BomProcessingStatus | None = None


class TagListItem(DependencyTrackModel):
    name: str
    project_count: int = 0
    policy_count: int = 0
    notification_rule_count: int = 0
    vulnerability_count: int = 0
    collection_project_count: int = 0


class ServerInfo(DependencyTrackModel):
    version: str | None = None
    application: str | None = None
    uuid: str | None = None
    timestamp: str | None = None
    framework: dict[str, Any] | None = None
