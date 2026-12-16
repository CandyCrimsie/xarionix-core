"""Real SDK-built, signed OCI packages; only disposable local build inputs."""

import json

from runtime_helpers import runtime_package

from scripts.module_ui_demo import copy_resources, image, prepare


def stateful_package(
    folder,
    *,
    platform,
    publisher,
    version="1.1.0",
    schema=1,
    key=None,
    backend="sqlite",
    demo=None,
    suffix="",
    frontend=None,
):
    folder.mkdir(mode=0o700, parents=True)
    app = prepare(
        folder / "build",
        publisher=publisher,
        version=version,
        schema=schema,
        backend=backend,
        demo=demo,
        suffix=suffix,
    )
    manifest = json.loads((app / "manifest.json").read_bytes())
    namespace = manifest["permissions"]["namespace"]
    archive = folder / "image.tar"
    image(app, archive, platform=platform, version=version, schema=schema)
    path, trust, report, contract = runtime_package(
        folder / "package",
        source=archive,
        transform=lambda distribution: copy_resources(app, distribution / "payload/resources", frontend),
        module=manifest["module"]["id"],
        namespace=namespace,
        publisher=publisher,
        version=version,
        key=key,
        manifest=manifest,
    )
    ui = app / "module-ui-v1.json"
    return {
        "path": path,
        "trust": trust,
        "report": report,
        "contract": contract,
        "manifest": manifest,
        "namespace": namespace,
        "backend": backend,
        "ui": json.loads(ui.read_bytes()) if ui.exists() else None,
    }
