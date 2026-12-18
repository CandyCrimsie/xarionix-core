import secrets

import pytest

from scripts.coordination_config import configuration


def test_transient_service_has_no_persistence_or_privileged_app_commands():
    password, health = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    value = configuration("disposable-stack", password, health)
    assert password not in value and health not in value
    assert 'save ""' in value and "appendonly no" in value
    assert "maxmemory-policy noeviction" in value and "user default off" in value
    assert "~xarionix:disposable-stack:v1:* -@all" in value
    for grant in ("+config", "+save", "+monitor", "+debug", "+flushall", "+@all"):
        assert grant not in value


@pytest.mark.parametrize("namespace", ["*", "a", "../stack", "stack\nuser evil on", "stack:foreign"])
def test_operator_namespace_is_not_acl_input(namespace):
    with pytest.raises(ValueError):
        configuration(namespace, secrets.token_urlsafe(32), secrets.token_urlsafe(32))
