"""Minimal smoke tests: import the SDK, construct the client, and make one mocked call."""

import pytest

from certifieddata_agent_commerce import CertifiedDataAgentCommerceClient


def test_import_and_construct_client():
    client = CertifiedDataAgentCommerceClient(api_key="cdp_test_example")
    assert client.payees is not None
    assert client.payment_intents is not None
    client.close()


def test_missing_api_key_raises():
    with pytest.raises(ValueError):
        CertifiedDataAgentCommerceClient()


def test_create_payee_mocked(httpx_mock):
    httpx_mock.add_response(
        method="POST",
        url="https://certifieddata.io/v1/payees",
        status_code=201,
        json={
            "id": "py_test_0001",
            "object": "payee",
            "entity_type": "company",
            "legal_name": "Example Co",
            "status": "pending",
        },
    )
    client = CertifiedDataAgentCommerceClient(api_key="cdp_test_example")
    payee = client.payees.create(
        entity_type="company",
        legal_name="Example Co",
        idempotency_key="create-payee-001",
    )
    assert payee["id"] == "py_test_0001"
    assert payee["object"] == "payee"

    request = httpx_mock.get_request()
    assert request is not None
    assert request.headers["authorization"] == "Bearer cdp_test_example"
    assert request.headers["idempotency-key"] == "create-payee-001"
    client.close()
