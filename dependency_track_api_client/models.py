from enum import StrEnum
from typing import Any, Optional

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
    comment: Optional[str] = None
    commenter: Optional[str] = None
    timestamp: Optional[int] = None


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
    first_occurrence: Optional[int] = None
    last_occurrence: Optional[int] = None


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
    first_occurrence: Optional[int] = None
    last_occurrence: Optional[int] = None


class PortfolioMetrics(ProjectMetrics):
    projects: int = 0
    vulnerable_projects: int = 0


class VulnerabilityMetrics(DependencyTrackModel):
    year: Optional[int] = None
    month: Optional[int] = None
    count: int = 0
    measured_at: Optional[int] = None


class Project(DependencyTrackModel):
    """
    Used for both the full project (`/project/{uuid}`) and the list items of the
    project listings, so all fields except `name` are optional.
    """

    name: str
    uuid: Optional[str] = None
    version: Optional[str] = None
    group: Optional[str] = None
    description: Optional[str] = None
    classifier: Optional[Classifier] = None
    active: Optional[bool] = None
    is_latest: Optional[bool] = None
    has_children: Optional[bool] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    swid_tag_id: Optional[str] = None
    tags: list[Tag] = Field(default_factory=list)
    parent: Optional[dict[str, Any]] = None
    metrics: Optional[ProjectMetrics] = None
    last_bom_import: Optional[int] = None
    last_bom_import_format: Optional[str] = None
    last_inherited_risk_score: Optional[float] = None
    inactive_since: Optional[int] = None


class ConciseProject(DependencyTrackModel):
    name: str
    uuid: str
    version: Optional[str] = None
    group: Optional[str] = None
    classifier: Optional[Classifier] = None
    active: bool = True
    is_latest: Optional[bool] = None
    has_children: bool = False
    tags: list[Tag] = Field(default_factory=list)
    teams: list[dict[str, Any]] = Field(default_factory=list)
    metrics: Optional[dict[str, Any]] = None
    last_bom_import: Optional[int] = None
    last_risk_score: Optional[float] = None


class ProjectProperty(DependencyTrackModel):
    group_name: str
    property_name: str
    property_type: PropertyType = PropertyType.STRING
    property_value: Optional[str] = None
    description: Optional[str] = None


class Component(DependencyTrackModel):
    name: str
    uuid: Optional[str] = None
    version: Optional[str] = None
    group: Optional[str] = None
    classifier: Optional[Classifier] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    description: Optional[str] = None
    license: Optional[str] = None
    license_expression: Optional[str] = None
    is_internal: Optional[bool] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    md5: Optional[str] = None
    project: Optional[dict[str, Any]] = None
    metrics: Optional[DependencyMetrics] = None
    last_inherited_risk_score: Optional[float] = None


class ComponentProperty(DependencyTrackModel):
    property_name: str
    property_type: PropertyType = PropertyType.STRING
    uuid: Optional[str] = None
    group_name: Optional[str] = None
    property_value: Optional[str] = None
    description: Optional[str] = None


class Vulnerability(DependencyTrackModel):
    uuid: str
    vuln_id: str
    source: str
    friendly_vuln_id: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[Severity] = None
    cvss_v2_base_score: Optional[float] = None
    cvss_v3_base_score: Optional[float] = None
    cvss_v4_score: Optional[float] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_kev: Optional[bool] = None
    cwes: list[dict[str, Any]] = Field(default_factory=list)
    aliases: list[dict[str, Any]] = Field(default_factory=list)
    published: Optional[str] = None
    updated: Optional[str] = None


class AffectedProject(DependencyTrackModel):
    uuid: str
    name: str
    version: Optional[str] = None
    active: Optional[bool] = None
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
    matrix: Optional[str] = None


class Analysis(DependencyTrackModel):
    """Audit trail of a finding (vulnerability on a component)."""

    analysis_state: AnalysisState = AnalysisState.NOT_SET
    is_suppressed: bool = False
    analysis_justification: Optional[AnalysisJustification] = None
    analysis_response: Optional[AnalysisResponse] = None
    analysis_details: Optional[str] = None
    analysis_comments: list[Comment] = Field(default_factory=list)


class PolicyViolation(DependencyTrackModel):
    uuid: str
    type: Optional[ViolationType] = None
    text: Optional[str] = None
    timestamp: Optional[int] = None
    component: Optional[dict[str, Any]] = None
    project: Optional[dict[str, Any]] = None
    policy_condition: Optional[dict[str, Any]] = None
    analysis: Optional[dict[str, Any]] = None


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
    status: Optional[BomProcessingStatus] = None


class TagListItem(DependencyTrackModel):
    name: str
    project_count: int = 0
    policy_count: int = 0
    notification_rule_count: int = 0
    vulnerability_count: int = 0
    collection_project_count: int = 0


class ServerInfo(DependencyTrackModel):
    version: Optional[str] = None
    application: Optional[str] = None
    uuid: Optional[str] = None
    timestamp: Optional[str] = None
    framework: Optional[dict[str, Any]] = None
