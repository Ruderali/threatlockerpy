import json

import mspcore
import pytest
import responses

from threatlockerpy import (
    AuthenticationError,
    ConfigurationError,
    NotFoundError,
    ThreatLockerClient,
    instance_base_url,
)

from .conftest import BASE


def test_instance_base_url():
    assert instance_base_url("EU1") == "https://portalapi.eu1.threatlocker.com/portalapi"


def test_requires_instance_or_base_url():
    with pytest.raises(ConfigurationError):
        ThreatLockerClient(api_key="x")
    with pytest.raises(ConfigurationError):
        ThreatLockerClient(api_key="", instance="g")


def test_token_not_in_repr(client):
    assert "test-token" not in repr(client)
    assert "test-token" not in repr(client.api_key)


def test_from_env():
    env = {"TL_API_KEY": "k", "TL_INSTANCE": "h", "TL_ORGANIZATION_ID": "org-1"}
    c = ThreatLockerClient.from_env("TL", environ=env)
    assert c.base_url == "https://portalapi.h.threatlocker.com/portalapi"
    assert c.organization_id == "org-1"


def test_from_env_missing_key():
    with pytest.raises(ConfigurationError):
        ThreatLockerClient.from_env("TL", environ={})


@responses.activate
def test_auth_and_org_headers(client):
    responses.get(f"{BASE}/Organization/OrganizationGetForMoveComputers", json=[])
    client.organization_id = "parent"
    client.list_organizations()
    headers = responses.calls[0].request.headers
    assert headers["Authorization"] == "test-token"  # raw token, no Bearer
    assert headers["ManagedOrganizationId"] == "parent"
    assert "OverrideManagedOrganizationId" not in headers


@responses.activate
def test_as_organization_restores_headers(client):
    responses.get(f"{BASE}/Organization/OrganizationGetForMoveComputers", json=[])
    client.organization_id = "parent"
    with client.as_organization("child"):
        client.list_organizations()
    client.list_organizations()
    inside, after = (c.request.headers for c in responses.calls)
    assert inside["ManagedOrganizationId"] == "child"
    assert inside["OverrideManagedOrganizationId"] == "child"
    assert after["ManagedOrganizationId"] == "parent"
    assert "OverrideManagedOrganizationId" not in after


@responses.activate
def test_errors_map_to_product_classes(client):
    responses.get(f"{BASE}/Computer/ComputerGetForEditById", status=404, json={"message": "nope"})
    responses.get(f"{BASE}/Policy/PolicyGetById", status=401, body="Unauthorized")
    with pytest.raises(NotFoundError) as exc:
        client.get_computer("c1")
    assert isinstance(exc.value, mspcore.NotFoundError)
    with pytest.raises(AuthenticationError):
        client.get_policy("p1")


@responses.activate
def test_search_pages_in_body(client):
    url = f"{BASE}/Computer/ComputerGetByAllParameters"
    responses.post(url, json=[{"computerId": "1"}, {"computerId": "2"}])
    responses.post(url, json=[{"computerId": "3"}])
    computers = list(client.list_computers(page_size=2, mode="Learning"))
    assert [c.computer_id for c in computers] == ["1", "2", "3"]
    bodies = [json.loads(c.request.body) for c in responses.calls]
    assert [b["pageNumber"] for b in bodies] == [1, 2]
    assert bodies[0]["pageSize"] == 2
    assert bodies[0]["action"] == "Learning"
    assert "computerGroup" not in bodies[0]  # None values are dropped
