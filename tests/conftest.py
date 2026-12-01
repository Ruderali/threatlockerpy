import pytest

from threatlockerpy import ThreatLockerClient

pytest_plugins = ["mspcore.testing.pytest_plugin"]

BASE = "https://portalapi.g.threatlocker.com/portalapi"


@pytest.fixture
def client(no_sleep):
    with ThreatLockerClient(api_key="test-token", instance="g", max_retries=1) as c:
        yield c
