import json
from datetime import datetime, timedelta, timezone

import responses

from threatlockerpy import ApprovalRequest

from .conftest import BASE

REQUEST = {
    "approvalRequestId": "11111111-1111-1111-1111-111111111111",
    "statusId": 1,
    "hostname": "PC-01",
    "username": "jdoe",
    "path": "c:\\users\\jdoe\\downloads\\tool.exe",
    "dateTime": "2026-11-30T09:00:00Z",
    "unknownField": "ignored",
    "approvalRequestTimerDto": {
        "requestDate": "2026-11-30T09:00:00Z",
        "actionedDate": "2026-11-30T09:45:00Z",
    },
}


@responses.activate
def test_list_organizations(client):
    responses.get(
        f"{BASE}/Organization/OrganizationGetForMoveComputers",
        json=[{"organizationId": "o1", "displayName": "Example Co"}],
    )
    orgs = client.list_organizations("Ex")
    assert orgs[0].organization_id == "o1"
    assert orgs[0].name == "Example Co"
    assert responses.calls[0].request.params == {"searchText": "Ex"}


@responses.activate
def test_find_organization(client):
    responses.get(
        f"{BASE}/Organization/OrganizationGetForMoveComputers",
        json=[{"organizationId": "o1", "displayName": "Example Co"}, {"displayName": "Example"}],
    )
    assert client.find_organization("example co").organization_id == "o1"


@responses.activate
def test_list_approval_requests_and_turnaround(client):
    responses.post(f"{BASE}/ApprovalRequest/ApprovalRequestGetByParameters", json=[REQUEST])
    reqs = list(client.list_approval_requests(status_id=1))
    assert len(reqs) == 1
    req = reqs[0]
    assert req.hostname == "PC-01"
    assert req.raw["unknownField"] == "ignored"
    assert req.turnaround == timedelta(minutes=45)
    assert client.turnaround_seconds(reqs) == [2700.0]
    body = json.loads(responses.calls[0].request.body)
    assert body["statusId"] == 1 and body["pageNumber"] == 1


def test_turnaround_undecided():
    req = ApprovalRequest.parse({"dateTime": "2026-11-30T09:00:00Z"})
    assert req.turnaround is None
    assert req.requested_at == datetime(2026, 11, 30, 9, tzinfo=timezone.utc)


def test_turnaround_prefers_total_seconds():
    req = ApprovalRequest.parse(
        {
            "approvalRequestTimerDto": {
                "requestDate": "2026-11-30T09:00:00Z",
                "actionedDate": "2026-11-30T10:00:00Z",
                "totalTimeInSeconds": 600,
            }
        }
    )
    assert req.turnaround == timedelta(minutes=10)


@responses.activate
def test_get_approval_request_and_count(client):
    responses.get(f"{BASE}/ApprovalRequest/ApprovalRequestGetById", json=REQUEST)
    responses.get(f"{BASE}/ApprovalRequest/ApprovalRequestGetCount", json=7)
    assert client.get_approval_request(REQUEST["approvalRequestId"]).status_id == 1
    assert client.count_pending_approval_requests() == 7


@responses.activate
def test_reject_sends_reason(client):
    responses.post(f"{BASE}/ApprovalRequest/ApprovalRequestUpdateForReject", json={})
    client.reject_approval_request([REQUEST], reason="Not business software")
    body = json.loads(responses.calls[0].request.body)
    assert body["rejectReason"] == "Not business software"
    assert body["approvalRequestDtos"][0]["hostname"] == "PC-01"


@responses.activate
def test_find_matching_applications(client):
    responses.post(
        f"{BASE}/Application/ApplicationGetMatchingList",
        json=[{"applicationId": "a1", "name": "Tool", "osType": 1}],
    )
    apps = client.find_matching_applications(sha256="abc", os_type=1)
    assert apps[0].display_name == "Tool"
    assert json.loads(responses.calls[0].request.body) == {"sha256": "abc", "osType": 1}


@responses.activate
def test_list_action_log(client):
    responses.post(
        f"{BASE}/ActionLog/ActionLogGetByParametersV2",
        json=[{"actionLogId": 5, "actionId": 2, "fullPath": "c:\\x.exe", "sha256Hash": "ff"}],
    )
    entries = list(
        client.list_action_log(datetime(2026, 11, 1), datetime(2026, 11, 2), action_id=2)
    )
    assert entries[0].action_log_id == 5 and entries[0].sha256 == "ff"
    call = responses.calls[0].request
    assert call.headers["usenewsearch"] == "true"
    body = json.loads(call.body)
    assert body["startDate"] == "2026-11-01T00:00:00"
    assert body["actionId"] == 2


@responses.activate
def test_list_system_audit_wrapped_payload(client):
    responses.post(
        f"{BASE}/SystemAudit/SystemAuditGetByParameters",
        json={"items": [{"username": "admin", "action": "Login"}]},
    )
    entries = list(client.list_system_audit("2026-11-01", "2026-11-02"))
    assert entries[0].action == "Login"
