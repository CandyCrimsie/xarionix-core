"""Generate the SDK metadata using the real local example and check each signed UI variant."""

import hashlib
import json
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from runtime_helpers import runtime_package

from app.domains.deployments.artifacts import validate_runtime
from app.domains.module_ui.contracts import UI_RESOURCE
from app.domains.packages.archive import verify
from app.domains.packages.codec import PackageError, canonical
from scripts import xpkg
from scripts.module_ui_demo import DEMOS, ROOT, copy_resources, prepare


@pytest.mark.parametrize("demo", list(DEMOS))
def test_late_bound_demo_declarations_with_signed_inventory(tmp_path, demo):
    suffix = uuid4().hex[:8]
    app = prepare(tmp_path / "build", publisher="ui-sample", version="1.1.0", demo=demo, suffix=suffix)
    manifest = json.loads((app / "manifest.json").read_bytes())
    module_id = f"demo-{demo}-{suffix}"
    namespace = module_id.replace("-", "_")
    assert manifest["module"]["id"] == module_id
    assert manifest["permissions"]["namespace"] == namespace
    # Unit fixture for the inventory only. Runtime behaviour is exercised by native E2E.
    package, trust, _, _ = runtime_package(
        tmp_path / "unit",
        publisher="ui-sample",
        module=module_id,
        namespace=namespace,
        manifest=manifest,
        transform=lambda dist: copy_resources(app, dist / "payload/resources"),
    )
    verified = verify(package, trust)
    validate_runtime(package, verified.manifest)
    sdk = verified.sdk_contract
    assert sdk["storage"]["engine"] == "postgresql"
    assert sdk["module_id"] == module_id
    assert sdk["namespace"] == namespace
    assert {"items-create", "items-read", "item-read", "status-read"} <= sdk["schemas"].keys()
    assert all(op["permission"].startswith(namespace + ".") for op in sdk["api_contract"]["operations"])
    if demo == "api-only":
        assert verified.ui_contract is None
        assert UI_RESOURCE not in {a.path for a in verified.manifest.artifacts}
        return
    ui = verified.ui_contract
    assert ui["module_id"] == module_id
    assert ui["namespace"] == namespace
    pages = {p["id"]: p for p in ui["pages"]}
    assert all(page.endswith("-" + suffix) for page in pages)
    assert pages["records-" + suffix]["details_page"] == "record-" + suffix
    assert all(link["page"] != "record-" + suffix for link in ui["navigation"])
    if demo == "business":
        assert {link["group"] for link in ui["navigation"]} == {namespace + ".business", None}
        assert ui["slots"][0]["page"] == "create-" + suffix
        assert pages["records-" + suffix]["title"]["ru"] == "Записи · 1.1.0"
    else:
        assert {link["title"]["ru"] for link in ui["navigation"] if link["group"] == "infrastructure"} == {
            "Сетевое оборудование",
            "Кабельные линии",
        }
        assert pages["lines-" + suffix]["source"] == "lines-read"
        assert pages["new-line-" + suffix]["actions"][0]["operation"] == "lines-create"
        assert {"lines-read", "lines-create"} <= sdk["schemas"].keys()


def test_committed_example_metadata_matches_registered_handlers(tmp_path):
    source = ROOT / "examples/modules/hello-business-postgresql"
    app = prepare(tmp_path / "build", publisher="example-runtime", version="2.0.0")
    for name in ("module-api-v1.json", "module-sdk-v1.json", "module-ui-v1.json"):
        assert (app / name).read_bytes() == (source / name).read_bytes()


def test_generate_validate_cli_prevents_overwrite_and_sdk_mismatch(tmp_path, monkeypatch, capsys):
    app = prepare(tmp_path / "build", publisher="ui-sample", version="1.1.1", demo="business", suffix="late")
    raw = json.loads((app / "module-ui-v1.json").read_bytes())
    source = tmp_path / "author.json"
    target = tmp_path / "module-ui-v1.json"
    source.write_text(json.dumps(raw, ensure_ascii=False, indent=2))
    args = [
        "--manifest",
        str(app / "manifest.json"),
        "--api-contract",
        str(app / "module-api-v1.json"),
        "--sdk-contract",
        str(app / "module-sdk-v1.json"),
    ]
    monkeypatch.setattr(
        sys, "argv", ["xpkg", "generate-ui", *args, "--ui-contract", str(source), "--output", str(target)]
    )
    assert xpkg.main() == 0
    assert target.read_bytes() == canonical(raw)
    assert json.loads(capsys.readouterr().out)["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert xpkg.main() == 1
    assert target.read_bytes() == canonical(raw)
    monkeypatch.setattr(sys, "argv", ["xpkg", "validate-ui", *args, "--ui-contract", str(target)])
    assert xpkg.main() == 0
    raw["pages"][0]["columns"][0]["key"] = "undeclared"
    target.write_bytes(canonical(raw))
    assert xpkg.main() == 1
    assert "module_ui_sdk_column_invalid" in capsys.readouterr().err


def test_generate_ui_rejects_duplicate_keys_before_writing(tmp_path):
    source = ROOT / "examples/modules/hello-business-postgresql"
    author = tmp_path / "author.json"
    author.write_text('{"schema_version":1,"schema_version":2}')
    target = tmp_path / "module-ui-v1.json"
    with pytest.raises(PackageError, match="duplicate_json_key"):
        xpkg.check_ui(
            source / "manifest.json",
            source / "module-api-v1.json",
            author,
            source / "module-sdk-v1.json",
            output=target,
        )
    assert not target.exists()


@pytest.mark.parametrize("suffix", ["", "../outside", "adm in", "a" * 17])
def test_bad_identity_is_rejected_before_copying_sources(tmp_path: Path, suffix):
    with pytest.raises(ValueError, match="invalid_demo_identity"):
        prepare(tmp_path / "context", publisher="ui-sample", version="1.1.1", demo="business", suffix=suffix)
    assert not (tmp_path / "context").exists()


def test_signed_custom_delivery_and_rights(tmp_path):
    from app.domains.module_gateway.contracts import APIContract
    from app.domains.module_ui.assets import asset
    from app.domains.module_ui.custom import CustomUI
    from app.domains.module_ui.discovery import UIIdentity
    from app.domains.module_ui.isolated import filtered
    from app.domains.packages.storage import Storage

    frontend = tmp_path / "code"
    frontend.mkdir()
    (frontend / "index.html").write_bytes(b'<script src="main.js"></script>')
    (frontend / "main.js").write_bytes(b'"use strict";')
    app = prepare(tmp_path / "build", publisher="ui-sample", version="1.1.0", demo="business", suffix="demo")
    manifest = json.loads((app / "manifest.json").read_bytes())
    package, trust, _, _ = runtime_package(
        tmp_path / "bundle",
        publisher="ui-sample",
        manifest=manifest,
        module=manifest["module"]["id"],
        namespace=manifest["permissions"]["namespace"],
        transform=lambda dist: copy_resources(app, dist / "payload/resources", frontend),
    )
    verified = verify(package, trust)
    validate_runtime(package, verified.manifest)
    ui = CustomUI.model_validate(verified.custom_contract)
    api = APIContract.model_validate(verified.api_contract)
    store = Storage(tmp_path / "store")
    sha = verified.package_sha256
    store.publish(package, sha)
    identity = UIIdentity(
        module_id=ui.module_id, namespace=ui.namespace, package_sha256=sha, revision="1" * 64
    )
    assert filtered(ui, api, frozenset(), identity) is None
    projection = filtered(ui, api, frozenset([ui.pages[0].permission]), identity)
    assert [op.id for op in projection.pages[0].operations] == ["items-read"]
    assert asset(store, sha, verified.manifest, "main.js") == b'"use strict";'
    for name in (
        "../main.js",
        "index.html?secret",
        "/main.js",
        "MAIN.JS",
        "main.js.map",
        "payload/resources/module-sdk-v1.json",
    ):
        with pytest.raises(KeyError):
            asset(store, sha, verified.manifest, name)
    blob = store.blob(sha)
    blob.chmod(0o600)
    blob.write_bytes(b"corrupted")
    with pytest.raises(ValueError):
        asset(store, sha, verified.manifest, "main.js")
    blob.unlink()
    blob.symlink_to(package)
    with pytest.raises(OSError):
        asset(store, sha, verified.manifest, "main.js")


def test_custom_contract_rejects_mismatched_metadata(tmp_path):
    import copy

    from app.domains.module_gateway.contracts import APIContract
    from app.domains.module_sdk.contracts import SDKContract
    from app.domains.module_ui.contracts import UIContract
    from app.domains.module_ui.custom import CustomUI, read_custom

    frontend = tmp_path / "frontend"
    frontend.mkdir()
    (frontend / "index.html").write_bytes(b"<script src='main.js'></script>")
    (frontend / "main.js").write_bytes(b"void 0")
    app = prepare(tmp_path / "build", publisher="ui-sample", version="1.1.0", demo="business", suffix="demo")
    manifest = json.loads((app / "manifest.json").read_bytes())
    package, trust, _, _ = runtime_package(
        tmp_path / "bundle",
        publisher="ui-sample",
        manifest=manifest,
        module=manifest["module"]["id"],
        namespace=manifest["permissions"]["namespace"],
        transform=lambda dist: copy_resources(app, dist / "payload/resources", frontend),
    )
    v = verify(package, trust)
    api = APIContract.model_validate(v.api_contract)
    sdk = SDKContract.model_validate(v.sdk_contract)
    ui = UIContract.model_validate(v.ui_contract)
    for mutate in (
        lambda c: c.update(schema_version=2),
        lambda c: c.update(bridge_version=7),
        lambda c: c.update(sdk_sha256="0" * 64),
        lambda c: c.update(api_sha256="0" * 64),
        lambda c: c.update(namespace="foreign"),
        lambda c: c["pages"][0].update(id=ui.pages[0].id),
        lambda c: c["pages"].append(c["pages"][0]),
        lambda c: c["pages"][0]["operations"][1].pop("confirmation"),
        lambda c: c["pages"][0]["operations"][0].update(id="absent"),
        lambda c: c["pages"][0]["operations"][0].update(effect="shell"),
        lambda c: c["navigation"][0].update(group="administration"),
        lambda c: c["groups"][0].update(id=c["namespace"] + ".system"),
        lambda c: c["navigation"][0].update(id="auth"),
        lambda c: c["navigation"][0].update(permission="foreign.items.read"),
        lambda c: c["pages"][0].update(permission="core.items.read"),
    ):
        data = copy.deepcopy(v.custom_contract)
        mutate(data)
        with pytest.raises((ValueError, PackageError)):
            CustomUI.model_validate(data).bind(v.manifest, api, sdk, ui)
    without = v.manifest.model_copy(
        update={
            "artifacts": [a for a in v.manifest.artifacts if not a.path.endswith("module-custom-ui-v1.json")]
        }
    )
    with pytest.raises(PackageError, match="custom_declaration_required"):
        read_custom(package, without, api, sdk, ui)
