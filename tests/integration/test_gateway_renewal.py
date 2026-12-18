"""Authenticated lease renewal in the real multi-worker managed stack."""

from uuid import uuid4

import httpx
import pytest
from test_deployment_control import deployment_identity as deployment_identity
from test_deployment_control import host as register_host
from test_managed_stack import actors as actors
from test_managed_stack import stack as stack
from test_module_gateway_e2e import gateway_identity
from test_module_installations import admin

pytestmark = pytest.mark.integration


def test_gateway_oidc_renewal_preserves_poll_sequence_and_fences_revocation(
    stack, actors, deployment_identity
):
    host = register_host(actors, stack, deployment_identity, {"contract": {"platform": "linux/amd64"}})
    agent = gateway_identity(stack)
    route = f"/deployment-hosts/{host['id']}/gateway-identity"
    binding = {"issuer": stack["issuer"], "subject": agent["subject"], "client_id": agent["client_id"]}
    assert admin(actors, "POST", route, json=binding).status_code == 201

    with httpx.Client(timeout=10, trust_env=False) as client:
        prefix = stack["config"]["PUBLIC_URL"] + f"/api/v1/module-gateway/hosts/{host['id']}"

        def bearer():
            response = client.post(
                stack["issuer"] + "/protocol/openid-connect/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": agent["client_id"],
                    "client_secret": agent["secret"],
                },
            )
            assert response.status_code == 200
            return {"Authorization": "Bearer " + response.json()["access_token"]}

        protocol = {"protocol": "module-gateway-poll-v1"}
        first = bearer()
        response = client.post(prefix + "/sessions", headers=first, json=protocol)
        assert response.status_code == 200 and response.json()["supports_renewal"] is True
        identifier = response.json()["session_id"]
        poll = {"session_id": identifier, "sequence": 1, "capacity": 0}
        assert client.post(prefix + "/poll", headers=first, json=poll).status_code == 200

        current = bearer()
        renewal = protocol | {"renew_session_id": identifier}
        response = client.post(prefix + "/sessions", headers=current, json=renewal)
        assert response.status_code == 200 and response.json()["session_id"] == identifier
        wrong = protocol | {"renew_session_id": str(uuid4())}
        assert client.post(prefix + "/sessions", headers=current, json=wrong).status_code == 409
        replay = client.post(prefix + "/poll", headers=current, json=poll)
        assert replay.status_code == 409
        assert replay.json()["detail"]["code"] == "gateway_replay_rejected"
        assert client.post(prefix + "/poll", headers=current, json=poll | {"sequence": 2}).status_code == 200
        assert admin(actors, "PATCH", route, json={"status": "revoked"}).status_code == 200
        assert client.post(prefix + "/sessions", headers=current, json=renewal).status_code == 403
