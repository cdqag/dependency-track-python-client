"""Helpers for building raw Dependency-Track API payloads used across client tests."""

BASE_API_URL = "http://localhost:12345/api"
API_KEY = "odt_test_key"
PROJECT_UUID = "11111111-1111-1111-1111-111111111111"
COMPONENT_UUID = "22222222-2222-2222-2222-222222222222"
VULN_UUID = "33333333-3333-3333-3333-333333333333"
TOKEN = "44444444-4444-4444-4444-444444444444"


def url(path):
    return f"{BASE_API_URL}{path}"


def make_project(name="my-app", version="1.0.0", uuid=PROJECT_UUID, **extra):
    return {"name": name, "version": version, "uuid": uuid, "active": True, "tags": [], **extra}


def make_projects(count, start=0):
    return [make_project(name=f"app-{i}", uuid=f"{i:08d}-0000-0000-0000-000000000000") for i in range(start, start + count)]


def make_component(name="log4j-core", version="2.14.0", uuid=COMPONENT_UUID, **extra):
    return {"name": name, "version": version, "uuid": uuid, "purl": f"pkg:maven/org.apache/{name}@{version}", **extra}


def make_finding(severity="HIGH"):
    return {
        "component": {"uuid": COMPONENT_UUID, "name": "log4j-core"},
        "vulnerability": {"uuid": VULN_UUID, "vulnId": "CVE-2021-44228", "severity": severity},
        "analysis": {"state": "NOT_SET", "isSuppressed": False},
        "attribution": {},
        "matrix": f"{PROJECT_UUID}:{COMPONENT_UUID}:{VULN_UUID}",
    }


def make_vulnerability(vuln_id="CVE-2021-44228", source="NVD"):
    return {"uuid": VULN_UUID, "vulnId": vuln_id, "source": source, "severity": "CRITICAL", "isKev": True}


def make_project_metrics(**extra):
    return {"components": 10, "critical": 1, "high": 2, "vulnerabilities": 3, "firstOccurrence": 1, "lastOccurrence": 2, **extra}
