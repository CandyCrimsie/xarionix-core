"""Required native rootless E2E. Real SDK/OCI, Core, PostgreSQL, Keycloak and business rows."""

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import test_managed_stack as managed
from stateful_helpers import stateful_package
from test_deployment_control import deployment_identity as deployment_identity
from test_module_gateway_e2e import gateway_identity
from test_module_installations import admin, apply, approve, installed, prepare
from test_module_installations import installer as installer
from test_runtime_e2e import live_agent as live_agent
from test_runtime_e2e import runtime_status, wait_job, wait_stopped
from test_sprint3 import grant, join, new_role

from app.domains.packages.codec import canonical
from app.domains.packages.storage import Storage
from scripts.deployment_agent.engine import Engine

actors, tenants = managed.actors, managed.tenants
pytestmark = [pytest.mark.integration, pytest.mark.runtime]


@pytest.fixture(scope="module", params=("postgresql", "sqlite"))
def storage_backend(request):
    return request.param


@pytest.fixture(scope="module")
def stack(tmp_path_factory, storage_backend):
    # One engine ID is unique in Core. Each backend gets an independent catalog
    # and realm so the real daemon can be reused after the first fixture exits.
    with managed.managed_stack(tmp_path_factory) as value:
        yield value


@pytest.fixture(scope="module")
def runtime_engine():
    if os.environ.get("XARIONIX_RUN_STATEFUL_TESTS") != "1":
        pytest.skip("Separate required stateful native job; set XARIONIX_RUN_STATEFUL_TESTS=1")
    raw = os.environ.get("XARIONIX_RUNTIME_ENGINE_SOCKET")
    if not raw:
        pytest.fail(
            "Stateful E2E requires a dedicated native rootless socket; no Docker Desktop/DinD fallback"
        )
    path = Path(raw)
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), trust_env=False) as client:
        info = client.get("http://engine/v1.52/info").json()
    outer = subprocess.check_output(["docker", "info", "--format", "{{.ID}}"], text=True).strip()
    assert info["ID"] != outer and info["Containers"] == 0
    assert info["OSType"] == "linux" and "name=rootless" in info["SecurityOptions"]
    assert str(info["CgroupVersion"]) == "2" and all(
        info[k] for k in ("MemoryLimit", "SwapLimit", "PidsLimit", "CpuCfsQuota")
    )
    engine = Engine(path, info["ID"])
    engine.platform = "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}.get(
        info["Architecture"], info["Architecture"]
    )
    engine.test_images, engine.test_installations = set(), set()
    before = {r["Id"] for r in engine.call("GET", "/images/json")}
    try:
        yield engine
    finally:
        # Only this fixture's disposable installations, after live_agent removed their containers.
        for volume in engine.call("GET", "/volumes").get("Volumes") or []:
            labels = volume.get("Labels") or {}
            if (
                labels.get("io.xarionix.storage.installation")
                or labels.get("io.xarionix.postgres.installation")
            ) in engine.test_installations and (
                labels.get("io.xarionix.storage.engine") or labels.get("io.xarionix.postgres.engine")
            ) == engine.expected_id:
                engine.call("DELETE", "/volumes/" + volume["Name"])
        for digest in sorted(engine.test_images):
            image = engine.call("GET", "/images/" + digest + "/json")
            if image and image["Id"] not in before:
                engine.call("DELETE", "/images/" + image["Id"], params={"force": "false", "noprune": "true"})
        engine.close()


def publish(actors, engine, value, store):
    result = admin(
        actors,
        "POST",
        "/packages",
        headers={"Content-Type": "application/octet-stream"},
        content=value["path"].read_bytes(),
    )
    assert result.status_code == 201, result.text
    store.publish(value["path"], value["report"]["package_sha256"])
    engine.test_images.update({value["contract"]["image_digest"], value["contract"]["config_digest"]})
    return value | {"package": result.json(), "storage": store}


@pytest.fixture
def runtime_bundle(actors, runtime_engine, tmp_path, storage_backend):
    publisher = "stateful-" + uuid4().hex[:12]
    value = stateful_package(
        tmp_path / "v1", platform=runtime_engine.platform, publisher=publisher, backend=storage_backend
    )
    if storage_backend == "postgresql":
        docker = ["docker", "--host", "unix://" + str(runtime_engine.socket)]
        tag = "xarionix-module-postgres:test-" + uuid4().hex
        subprocess.run(
            [*docker, "build", "--tag", tag, "deploy/module-postgresql"],
            cwd=managed.ROOT,
            check=True,
            capture_output=True,
            timeout=420,
        )
        image_id = subprocess.check_output(
            [*docker, "image", "inspect", "--format", "{{.Id}}", tag], text=True
        ).strip()
        runtime_engine.postgres_image = image_id
        runtime_engine.test_images.add(image_id)
    else:
        runtime_engine.postgres_image = None
    response = admin(
        actors,
        "POST",
        "/package-publishers",
        json={"publisher_id": publisher, "display_name": "SDK storage E2E"},
    )
    assert response.status_code == 201, response.text
    pid = response.json()["id"]
    response = admin(
        actors,
        "POST",
        f"/package-publishers/{pid}/keys",
        json={"key_id": "test-key", "public_key": value["trust"].keys[0].public_key},
    )
    assert response.status_code == 201, response.text
    assert (
        admin(
            actors, "PUT", f"/package-publishers/{pid}/namespaces", json={"namespaces": [value["namespace"]]}
        ).status_code
        == 200
    )
    return publish(actors, runtime_engine, value, Storage(tmp_path / "cas")) | {"publisher": publisher}


def deployment(actors, installation, host, operation="start", *, backup=None, migrate=False, expected=201):
    current = runtime_status(actors, installation["id"])
    body = {
        "idempotency_key": str(uuid4()),
        "installation_id": installation["id"],
        "host_id": host["id"],
        "operation": operation,
        "expected_installation_generation": installation["generation"],
        "expected_deployment_generation": current["generation"] if current else 0,
        "profile": "module-api-postgres-v1"
        if installation["module_id"] == "hello-business-pg"
        else "module-api-stateful-v1",
    }
    if backup:
        body["backup_id"] = backup
    if migrate:
        body["allow_migration"] = True
    response = admin(actors, "POST", "/deployment-plans", json=body)
    assert response.status_code == expected, response.text
    if expected != 201:
        return response
    plan = response.json()
    assert plan["body"]["storage"]["maximum_bytes"] == 67108864
    response = admin(
        actors, "POST", f"/deployment-plans/{plan['id']}/approve", json={"digest": plan["digest"]}
    )
    assert response.status_code == 200, response.text
    try:
        return wait_job(actors, installation["id"], response.json()["job_id"])
    except AssertionError:
        import json

        for line in (Path(host["storage_root"]).parent / "agent.log").read_text().splitlines():
            try:
                diagnostic = json.loads(line)
                if diagnostic.get("event") in {
                    "module_storage_error",
                    "deployment_failure",
                    "engine_operation_error",
                    "postgres_command_error",
                }:
                    print(diagnostic, flush=True)
            except ValueError:
                pass
        raise


async def test_real_stateful_company_data_restart_upgrade_migration_backup_restore_and_retention(
    stack, actors, tenants, installer, runtime_bundle, runtime_engine, live_agent, tmp_path
):
    bundle, engine = runtime_bundle, runtime_engine
    module_id, namespace, backend = bundle["manifest"]["module"]["id"], bundle["namespace"], bundle["backend"]
    host, _, _ = live_agent
    plan = prepare(actors, bundle)
    assert plan["plan"]["module_storage"]["required_profile"] == (
        "module-api-postgres-v1" if backend == "postgresql" else "module-api-stateful-v1"
    )
    if backend == "postgresql":
        initial_ui = plan["plan"]["module_ui"]
        assert initial_ui["sha256"] == hashlib.sha256(canonical(bundle["ui"])).hexdigest()
        assert initial_ui["previous_sha256"] is None
        assert initial_ui["changes"]["pages"]["added"] == ["create", "record", "records"]
        assert initial_ui["changes"]["actions"]["added"] == ["create/save"]
        assert initial_ui["changes"]["slots"]["added"] == ["quick-create"]
    else:
        assert "module_ui" not in plan["plan"]
    approve(actors, plan)
    await apply(installer, bundle, plan)
    installation = installed(actors, module_id)
    engine.test_installations.add(installation["id"])
    identity = gateway_identity(stack)
    response = admin(
        actors,
        "POST",
        f"/deployment-hosts/{host['id']}/gateway-identity",
        json={"issuer": stack["issuer"], "subject": identity["subject"], "client_id": identity["client_id"]},
    )
    assert response.status_code == 201, response.text
    deployment(actors, installation, host)
    print("Stateful E2E: initial schema and real rootless isolation passed", flush=True)
    enabled = prepare(actors, bundle, "enable", installation["generation"])
    approve(actors, enabled)
    await apply(installer, bundle, enabled)
    installation = installed(actors, module_id)
    # A new installation generation requires a reviewed exact runtime configuration.
    deployment(actors, installation, host)
    environment = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
    environment |= {
        "XARIONIX_GATEWAY_" + key: str(value)
        for key, value in {
            "CORE_URL": stack["config"]["PUBLIC_URL"],
            "ISSUER": stack["issuer"],
            "CLIENT_ID": identity["client_id"],
            "CLIENT_SECRET": identity["secret"],
            "HOST_ID": host["id"],
            "ENGINE_SOCKET": engine.socket,
            "ENGINE_ID": engine.expected_id,
            "STORAGE_ROOT": host["storage_root"],
            "ISOLATED_HTTP": "true",
        }.items()
    }
    process = await asyncio.to_thread(
        subprocess.Popen,
        [sys.executable, "-m", "scripts.gateway_agent"],
        cwd=managed.ROOT,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    call = actors["request"]
    a, b = tenants["alice"], tenants["bob"]

    def operation(actor, company, op="items-read", body=None, *, revision=None):
        return call(
            actor,
            "POST",
            f"/companies/{company}/modules/{module_id}/operations/{op}",
            json=body or {},
            headers={"X-Xarionix-UI-Revision": revision} if revision else {},
        )

    def discover(actor="alice"):
        response = call(actor, "GET", f"/companies/{a}/ui/navigation")
        assert response.status_code == 200, response.text
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json()["company_id"] == a
        return next((item for item in response.json()["modules"] if item["module_id"] == module_id), None)

    def page(actor, page_id):
        response = call(actor, "GET", f"/companies/{a}/ui/modules/{module_id}/pages/{page_id}")
        assert response.headers["Cache-Control"] == "no-store"
        return response

    def assert_hidden(actor="alice"):
        assert discover(actor) is None
        assert page(actor, "record").status_code == 404

    def check_version(value, stale_revision):
        visible = discover()
        assert visible["package_sha256"] == value["report"]["package_sha256"]
        assert visible["revision"] != stale_revision
        table = page("alice", "records").json()
        assert table["revision"] == visible["revision"]
        version = value["manifest"]["module"]["version"]
        assert table["page"]["title"]["ru"] == f"Записи · {version}"
        refused = operation("alice", a, "items-create", {"name": "stale-write"}, revision=stale_revision)
        assert refused.status_code == 409 and refused.json()["detail"]["code"] == "module_ui_revision_changed"
        current = operation("alice", a, revision=visible["revision"])
        assert current.status_code == 200 and current.json()["body"]["version"] == version
        return visible

    def values(actor, company):
        result = operation(actor, company)
        assert result.status_code == 200, result.text
        assert result.json()["body"]["company_id"] == company
        return {item["name"] for item in result.json()["body"]["items"]}

    def grant_access():
        for actor, company in (("alice", a), ("bob", b)):
            role = new_role(
                actors,
                company,
                [f"{namespace}.items.read", f"{namespace}.items.create", f"{namespace}.status.read"],
                actor=actor,
            )
            members = call(actor, "GET", f"/companies/{company}/members").json()["items"]
            member = next(m["id"] for m in members if m["user_id"] == actors["identities"][actor]["user_id"])
            assert grant(actors, company, member, role["id"], actor=actor).status_code == 204

    async def enable_version(value):
        current = installed(actors, module_id)
        assert operation("alice", a).status_code in {403, 404, 409}
        if backend == "postgresql":
            assert_hidden()
        plan = prepare(actors, value, "enable", current["generation"])
        approve(actors, plan)
        await apply(installer, value, plan)
        current = installed(actors, module_id)
        deployment(actors, current, host)
        grant_access()  # Explicit reviewed grants for the new permission epoch.
        return current

    try:
        # Neither owning a company nor administering Core grants module business permissions.
        assert_hidden()
        assert call("admin", "GET", f"/companies/{a}/ui/navigation").status_code == 404
        assert call("machine", "GET", f"/companies/{a}/ui/navigation").status_code == 403
        grant_access()
        if backend == "postgresql":
            module_ui = discover()
            assert len(module_ui["navigation"]) == 3
            assert len(module_ui["slots"]) == 1
            assert {item["group"] for item in module_ui["navigation"]} == {
                "modules",
                "hello_pg.business",
                None,
            }
            hidden = page("alice", "record")
            assert hidden.status_code == 200 and hidden.json()["page"]["type"] == "details"
            assert call("alice", "GET", f"/companies/{b}/ui/navigation").status_code == 404
        else:
            assert_hidden()  # SQLite has a signed API and no declared UI.
        deadline = time.monotonic() + 20
        status = operation("alice", a, "status-read")
        while status.status_code in {503, 504} and time.monotonic() < deadline:
            assert process.poll() is None
            await asyncio.sleep(0.2)
            status = operation("alice", a, "status-read")
        assert status.status_code == 200, status.text
        if backend == "postgresql" and os.environ.get("XARIONIX_GATEWAY_BENCHMARK") in {"before", "after"}:
            import threading

            from gateway_benchmark import measure

            token_lock = threading.Lock()
            credential = {"value": "", "until": 0.0}
            with httpx.Client(
                base_url=stack["config"]["PUBLIC_URL"], timeout=20, trust_env=False
            ) as benchmark_client:

                def prepare_benchmark():
                    with token_lock:
                        if time.monotonic() >= credential["until"]:
                            credential["value"] = managed.token(stack, "integration-alice")
                            credential["until"] = time.monotonic() + 120
                        bearer = credential["value"]

                    def perform(actor, company, op, body):
                        return benchmark_client.post(
                            f"/api/v1/companies/{company}/modules/{module_id}/operations/{op}",
                            json=body,
                            headers={"Authorization": "Bearer " + bearer},
                        )

                    return perform

                operation.prepare = prepare_benchmark
                await asyncio.to_thread(measure, operation, a, engine)
            return  # Dedicated measurement; ordinary runs still execute the entire lifecycle below.
        for actor, company, name in (("alice", a, "A1"), ("bob", b, "B1")):
            created = operation(actor, company, "items-create", {"name": name})
            if created.status_code != 200:
                current = runtime_status(actors, installation["id"])
                print(
                    "Stateful E2E write diagnostic",
                    actor,
                    {
                        k: current.get(k)
                        for k in (
                            "observed",
                            "health",
                            "desired",
                            "generation",
                            "safe_error_code",
                            "last_seen",
                        )
                    },
                    flush=True,
                )
            assert created.status_code == 200, created.text  # Never retry an uncertain write.
        assert values("alice", a) == {"A1"} and values("bob", b) == {"B1"}
        if backend == "postgresql":
            result = operation("alice", a)
            item_id = result.json()["body"]["items"][0]["id"]
            details = operation("alice", a, "item-read", {"id": item_id})
            assert details.status_code == 200 and details.json()["body"]["item"]["name"] == "A1"
            assert operation("bob", b, "item-read", {"id": item_id}).status_code != 200
            guarded = operation("alice", a, revision=module_ui["revision"])
            assert guarded.status_code == 200, guarded.text
            stale = operation("alice", a, revision="0" * 64)
            assert stale.status_code == 409 and stale.json()["detail"]["code"] == "module_ui_revision_changed"
            member = join(actors, a)
            read_role = new_role(actors, a, [f"{namespace}.items.read"])
            assert grant(actors, a, member, read_role["id"]).status_code == 204
            readonly = discover("carol")
            assert {p["id"] for p in readonly["pages"]} == {"records", "record"}
            assert not readonly["slots"] and not readonly["groups"]
            assert all(link["page"] == "records" for link in readonly["navigation"])
            assert page("carol", "record").status_code == 200
            assert page("carol", "create").status_code == 404
            assert values("carol", a) == {"A1"}
            denied = operation(
                "carol", a, "items-create", {"name": "forbidden"}, revision=readonly["revision"]
            )
            assert (
                denied.status_code == 403 and denied.json()["detail"]["code"] == "company_permission_denied"
            )
            # Every Gateway attempt reaching dispatch has an operation_finished record, including failures.
            with managed.sql_connection(stack) as db:
                assert db.execute(
                    "SELECT count(*) FROM audit_events WHERE company_id=%s AND actor_user_id=%s "
                    "AND action='gateway.operation_finished' AND details->>'operation_id'='items-create'",
                    (a, actors["identities"]["carol"]["user_id"]),
                ).fetchone() == (0,)
            assert (
                call(
                    "alice", "DELETE", f"/companies/{a}/members/{member}/roles/{read_role['id']}"
                ).status_code
                == 204
            )
            assert_hidden("carol")
            assert operation("carol", a, revision=readonly["revision"]).status_code == 403
            assert values("alice", a) == {"A1"}
        print("Stateful E2E: separate company rows persisted", flush=True)
        if backend == "postgresql":
            info = next(
                row
                for row in engine.call("GET", "/containers/json")
                if row.get("Labels", {}).get("io.xarionix.deployment.installation") == installation["id"]
            )
            probe = r"""import json,psycopg,socket,os
v=json.load(open('/run/xarionix-db/connection.json'))
kw=dict(host='/run/xarionix-postgresql',dbname=v['database'],user=v['user'],password=v['password'],connect_timeout=2)
with psycopg.connect(**kw,autocommit=True) as c:
 assert c.execute('SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone()==(False,False,False,False,False)
 for statement in ('CREATE ROLE forbidden','CREATE DATABASE forbidden','CREATE TABLE forbidden(id int)','UPDATE xarionix_schema SET version=99','SELECT rolpassword FROM pg_authid'):
  try: c.execute(statement)
  except psycopg.errors.InsufficientPrivilege: pass
  else: raise AssertionError('runtime DDL or admin privilege granted')
for db in ('postgres','template1','xarionix_core','keycloak','xarionix_erp','foreign_module'):
 try: psycopg.connect(**(kw|{'dbname':db})).close()
 except psycopg.Error: pass
 else: raise AssertionError('foreign database accessible')
s=socket.socket();s.settimeout(1)
try: s.connect(('192.0.2.1',443))
except OSError: pass
else: raise AssertionError('runtime egress available')
finally: s.close()
assert not os.path.exists('/var/run/docker.sock')
print(json.dumps({'postgres_isolation':'passed'}))
"""
            # The negative authentication attempts run in series under the real
            # cgroup quota. Keep the production healthcheck's 5s deadline intact.
            probe_id = engine.call(
                "POST",
                f"/containers/{info['Id']}/exec",
                json={
                    "User": "10001:10001",
                    "AttachStdout": True,
                    "AttachStderr": True,
                    "Cmd": ["/usr/local/bin/python", "-I", "-c", probe],
                },
            )["Id"]
            stream = engine.call(
                "POST", f"/exec/{probe_id}/start", json={"Detach": False, "Tty": False}, timeout=30
            )
            result = engine.call("GET", f"/exec/{probe_id}/json")
            assert result["ExitCode"] == 0, "PostgreSQL role or network isolation probe failed"
            assert len(stream) >= 8 and stream[:4] == b"\x01\0\0\0"
            output = stream[8 : 8 + int.from_bytes(stream[4:8], "big")]
            assert json.loads(output)["postgres_isolation"] == "passed"
            print("PostgreSQL E2E: real SQL privilege and network denials passed", flush=True)

        assert operation("alice", b).status_code == 404
        assert operation("alice", a, "items-create", {"name": "bad", "company_id": b}).status_code != 200
        deployment(actors, installation, host, "restart")
        if backend == "postgresql":
            restarted_ui = check_version(bundle, module_ui["revision"])
        assert values("alice", a) == {"A1"} and values("bob", b) == {"B1"}
        print("Stateful E2E: restart persistence passed", flush=True)
        key = bundle["path"].parent / "private.key"
        compatible = publish(
            actors,
            engine,
            stateful_package(
                tmp_path / "v111",
                platform=engine.platform,
                publisher=bundle["publisher"],
                backend=backend,
                version="1.1.1",
                key=key,
            ),
            bundle["storage"],
        )
        update = prepare(actors, compatible, "update", installation["generation"])
        if backend == "postgresql":
            changed_ui = update["plan"]["module_ui"]
            assert changed_ui["previous_sha256"] == initial_ui["sha256"]
            assert changed_ui["sha256"] == hashlib.sha256(canonical(compatible["ui"])).hexdigest()
            assert changed_ui["changes"]["pages"]["changed"] == ["records"]
            assert discover() == restarted_ui  # Import and plan creation cannot activate a new declaration.
        approve(actors, update)
        await apply(installer, compatible, update)
        installation = installed(actors, module_id)
        wait_stopped(actors, installation["id"], "quarantined")
        deployment(actors, installation, host, "upgrade")
        installation = await enable_version(compatible)
        if backend == "postgresql":
            compatible_ui = check_version(compatible, restarted_ui["revision"])
        assert values("alice", a) == {"A1"} and values("bob", b) == {"B1"}
        print("Stateful E2E: compatible upgrade persistence passed", flush=True)
        deployment(actors, installation, host, "stop")
        if backend == "postgresql":
            assert_hidden()
        migrated = publish(
            actors,
            engine,
            stateful_package(
                tmp_path / "v120",
                platform=engine.platform,
                publisher=bundle["publisher"],
                backend=backend,
                version="1.2.0",
                schema=2,
                key=key,
            ),
            bundle["storage"],
        )
        update = prepare(actors, migrated, "update", installation["generation"])
        approve(actors, update)
        await apply(installer, migrated, update)
        installation = installed(actors, module_id)
        wait_stopped(actors, installation["id"], "quarantined")
        # Catalog update and its security stop advance the allocation revision.
        # Back up the stopped previous runtime after this reconciliation, before
        # any new image is allowed to migrate the data.
        deployment(actors, installation, host, "backup")
        metadata = admin(actors, "GET", f"/runtime-deployments/{installation['id']}/storage").json()
        backup = metadata["items"][0]["id"]
        first_epoch = metadata["allocation"]["epoch_id"]
        print("Stateful E2E: stopped-writer backup passed", flush=True)
        refused = deployment(actors, installation, host, "upgrade", expected=409)
        assert refused.json()["detail"]["code"] == "storage_migration_requires_fresh_backup_and_approval"
        deployment(actors, installation, host, "upgrade", backup=backup, migrate=True)
        installation = await enable_version(migrated)
        if backend == "postgresql":
            migrated_ui = check_version(migrated, compatible_ui["revision"])
        print("Stateful E2E: approved schema migration passed", flush=True)
        assert values("alice", a) == {"A1"} and values("bob", b) == {"B1"}
        assert operation("alice", a, "items-create", {"name": "A2"}).status_code == 200
        rollback = prepare(actors, compatible, "rollback", installation["generation"])
        if backend == "postgresql":
            assert rollback["plan"]["module_ui"]["sha256"] == changed_ui["sha256"]
            assert rollback["plan"]["module_ui"]["changes"]["pages"]["changed"] == ["records"]
        approve(actors, rollback)
        await apply(installer, compatible, rollback)
        installation = installed(actors, module_id)
        wait_stopped(actors, installation["id"], "quarantined")
        refused = deployment(actors, installation, host, "rollback", expected=409)
        assert refused.json()["detail"]["code"] == "storage_schema_incompatible"
        if backend == "postgresql":
            assert_hidden()
        # Quarantine has already physically stopped the writer. Do not enqueue
        # a redundant ordinary stop that security reconciliation can supersede.
        deployment(actors, installation, host, "restore", backup=backup)
        metadata = admin(actors, "GET", f"/runtime-deployments/{installation['id']}/storage").json()
        assert metadata["allocation"]["epoch_id"] != first_epoch
        assert metadata["allocation"]["data_schema_version"] == 1
        assert metadata["allocation"]["retained_epoch_count"] == 1
        deployment(actors, installation, host)
        installation = await enable_version(compatible)
        if backend == "postgresql":
            restored_ui = check_version(compatible, migrated_ui["revision"])
            assert restored_ui["revision"] != compatible_ui["revision"]  # Same package, new generation.
            assert operation("alice", a, revision=compatible_ui["revision"]).status_code == 409
        print("Stateful E2E: restore into new epoch and compatible rollback passed", flush=True)
        assert values("alice", a) == {"A1"} and values("bob", b) == {"B1"}
        status = runtime_status(actors, installation["id"])
        info = engine.inspect(status["container_id"])
        assert info["Config"]["User"] == "10001:10001" and info["HostConfig"]["ReadonlyRootfs"] is True
        assert info["HostConfig"]["NetworkMode"] == "none"
        assert len(info["Mounts"]) == (2 if backend == "postgresql" else 1)
        assert all(m["Type"] == "volume" for m in info["Mounts"])
        if backend == "postgresql":
            assert all(m["RW"] is False for m in info["Mounts"])
        else:
            assert info["Mounts"][0]["Destination"] == "/data"
        assert all(
            not any(secret in entry for secret in ("DB_PASSWORD=", "CLIENT_SECRET=", "ACCESS_TOKEN="))
            for entry in info["Config"]["Env"]
        )
        disabled = prepare(actors, compatible, "disable", installation["generation"])
        if backend == "postgresql":
            assert disabled["plan"]["module_ui"]["changes"]["pages"]["removed"] == [
                "create",
                "record",
                "records",
            ]
        approve(actors, disabled)
        await apply(installer, compatible, disabled)
        assert_hidden()
        installation = installed(actors, module_id)
        wait_stopped(actors, installation["id"], "quarantined")
        assert operation("alice", a).status_code in {403, 404, 409}
        deployment(actors, installation, host, "deprovision")
        uninstall = prepare(actors, compatible, "uninstall", installation["generation"])
        approve(actors, uninstall)
        await apply(installer, compatible, uninstall)
        assert_hidden()
        retained = admin(actors, "GET", f"/runtime-deployments/{installation['id']}/storage")
        assert (
            retained.status_code == 200
            and retained.json()["allocation"]["epoch_id"] == metadata["allocation"]["epoch_id"]
        )
        volumes = engine.call("GET", "/volumes")["Volumes"]
        assert len(
            [
                v
                for v in volumes
                if (
                    (v.get("Labels") or {}).get("io.xarionix.storage.installation")
                    or (v.get("Labels") or {}).get("io.xarionix.postgres.installation")
                )
                == installation["id"]
            ]
        ) == (8 if backend == "postgresql" else 2)
        assert (
            admin(actors, "DELETE", f"/runtime-deployments/{installation['id']}/storage").status_code == 405
        )
    finally:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
