"""Generate and pack independent PostgreSQL SDK examples from reviewed local sources only."""

import argparse
import copy
import hashlib
import json
import os
import re
import shutil

# Fixed SDK entry point, no shell or uploaded source.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.domains.packages.codec import PackageError, canonical, load_json
from app.domains.packages.schema import Publisher
from scripts.compose_check import ROOT, docker
from scripts.runtime_artifact import convert
from scripts.xpkg import check_ui, pack

DEMOS = {
    "business": "Деловые записи",
    "infrastructure": "Сетевая инфраструктура",
    "api-only": "Пример без интерфейса",
}
RESOURCES = ("module-api-v1.json", "module-sdk-v1.json", "module-ui-v1.json")


def variant(manifest: dict[str, Any], ui: dict[str, Any], demo: str, suffix: str) -> dict[str, Any] | None:
    """Assign the same identity to SDK, permission declarations, page links and installation."""
    if demo not in DEMOS or not re.fullmatch(r"[a-z0-9]{1,16}", suffix):
        raise ValueError("invalid_demo_identity")
    module_id = f"demo-{demo}-{suffix}"
    namespace = module_id.replace("-", "_")
    manifest["module"].update(id=module_id, name=DEMOS[demo])
    manifest["permissions"]["namespace"] = namespace
    for permission in manifest["permissions"]["definitions"]:
        permission["key"] = namespace + "." + permission["key"].split(".", 1)[1]
    if demo == "api-only":
        return None

    ui.update(module_id=module_id, namespace=namespace)
    pages = {page["id"]: page for page in ui["pages"]}
    links = {link["id"]: link for link in ui["navigation"]}
    table, form = pages["records"], pages["create"]
    records, create = links["records"], links["create"]
    group = namespace + ".business"
    ui["groups"][0]["id"] = group
    create["group"] = records["group"] = group
    if demo == "infrastructure":
        for operation, description in (("read", "Просмотр линий"), ("create", "Создание линий")):
            manifest["permissions"]["definitions"].append(
                {"key": f"{namespace}.lines.{operation}", "scope": "company", "description": description}
            )
        ui["groups"] = []
        equipment = {"ru": "Сетевое оборудование", "en": "Network devices"}
        cable = {"ru": "Кабельные линии", "en": "Cable lines"}
        create_device = {"ru": "Добавить оборудование", "en": "Add device"}
        create_cable = {"ru": "Добавить линию", "en": "Add cable"}
        table["title"], form["title"] = equipment, create_device
        records.update(group="infrastructure", title=equipment, icon="lucideNetwork")
        create.update(group="modules", title=create_device)
        lines = copy.deepcopy(table)
        lines.pop("details_page")
        lines.update(id="lines", title=cable, permission=f"{namespace}.lines.read", source="lines-read")
        new_line = copy.deepcopy(form)
        new_line.update(id="new-line", title=create_cable, permission=f"{namespace}.lines.create")
        new_line["actions"][0].update(operation="lines-create", permission=new_line["permission"])
        ui["pages"].extend((lines, new_line))
        ui["navigation"] = [
            records,
            dict(
                records,
                id="lines",
                page="lines",
                order=300,
                title=cable,
                icon="lucideCable",
                permission=lines["permission"],
            ),
            create,
            dict(
                create,
                id="new-line",
                page="new-line",
                order=300,
                title=create_cable,
                icon="lucideCable",
                permission=new_line["permission"],
            ),
        ]
        ui["slots"] = []
    for page in ui["pages"]:
        page["id"] += "-" + suffix
        if page.get("details_page"):
            page["details_page"] += "-" + suffix
        for binding in [page, *page.get("actions", [])]:
            binding["permission"] = namespace + "." + binding["permission"].split(".", 1)[1]
    for link in ui["navigation"] + ui["slots"]:
        link["page"] += "-" + suffix
        link["permission"] = namespace + "." + link["permission"].split(".", 1)[1]
    return ui


def prepare(
    context: Path,
    *,
    publisher: str,
    version: str,
    schema: int = 1,
    backend: str = "postgresql",
    demo: str | None = None,
    suffix: str = "",
) -> Path:
    """Create one new minimal build context. Signing material is never part of it."""
    if backend not in {"sqlite", "postgresql"} or (demo is not None and backend != "postgresql"):
        raise ValueError("invalid_demo_backend")
    if schema not in {1, 2} or not re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}", version):
        raise ValueError("invalid_demo_version")
    Publisher(id=publisher)
    example = "hello-business-postgresql" if backend == "postgresql" else "hello-business-stateful"
    source = ROOT / "examples/modules" / example
    manifest = load_json((source / "manifest.json").read_bytes())
    manifest["module"]["version"], manifest["publisher"]["id"] = version, publisher
    declaration = None
    if backend == "postgresql":
        declaration = load_json((source / "module-ui-v1.json").read_bytes(), 65536)
        if demo is not None or declaration["package_version"] != version:
            page = next(page for page in declaration["pages"] if page["id"] == "records")
            page["title"] = {lang: f"{label} · {version}" for lang, label in page["title"].items()}
        declaration["package_version"] = version
        if demo is not None:
            declaration = variant(manifest, declaration, demo, suffix)

    context.mkdir(mode=0o700, parents=True)
    sdk = context / "sdk/python/src/xarionix_sdk"
    sdk.mkdir(parents=True)
    for path in (ROOT / "sdk/python/src/xarionix_sdk").glob("*.py"):
        shutil.copyfile(path, sdk / path.name)
    app = context / "examples/modules" / example
    app.mkdir(parents=True)
    for name in ("Dockerfile", "hello.py"):
        shutil.copyfile(source / name, app / name)
    if backend == "postgresql":
        shutil.copyfile(source / "migrate.py", app / "migrate.py")
    (app / "manifest.json").write_bytes(canonical(manifest))
    environment = {k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}
    environment |= {
        "PYTHONPATH": str(sdk.parent.resolve()),
        "HELLO_VERSION": version,
        "HELLO_DATA_SCHEMA": str(schema),
    }
    # Import the checked-in demo via the SDK in a child process with a minimal environment.
    subprocess.run(  # nosec B603
        [
            sys.executable,
            "-B",
            "-m",
            "xarionix_sdk",
            "metadata",
            "hello:module",
            "--manifest",
            "manifest.json",
            "--output",
            ".",
        ],
        cwd=app,
        env=environment,
        capture_output=True,
        check=True,
        timeout=30,
    )
    if declaration is not None:
        (app / "module-ui-v1.json").write_bytes(canonical(declaration))
        check_ui(app / "manifest.json", app / RESOURCES[0], app / RESOURCES[2], app / RESOURCES[1])
    return app


def image(app: Path, archive: Path, *, platform: str, version: str, schema: int) -> None:
    if platform not in {"linux/amd64", "linux/arm64"} or archive.exists():
        raise ValueError("invalid_demo_export")
    tag = "xarionix-module-demo:" + uuid4().hex
    docker(
        [
            "build",
            "--platform",
            platform,
            "-f",
            str((app / "Dockerfile").resolve()),
            "--build-arg",
            "HELLO_VERSION=" + version,
            "--build-arg",
            "HELLO_DATA_SCHEMA=" + str(schema),
            "-t",
            tag,
            str(app.resolve().parents[2]),
        ],
        timeout=600,
    )
    try:
        docker(["image", "save", "--output", str(archive.resolve()), tag], timeout=120)
    finally:
        docker(["image", "rm", tag], timeout=30)


def copy_resources(app: Path, destination: Path, frontend: Path | None = None) -> None:
    for name in RESOURCES:
        if (app / name).is_file():
            shutil.copyfile(app / name, destination / name)

    if frontend is not None:
        declaration = load_json((app / "module-ui-v1.json").read_bytes(), 65536)
        if frontend.is_symlink() or not frontend.is_dir():
            raise ValueError("invalid_frontend")
        output = destination.parent / "frontend"
        output.mkdir(mode=0o700)
        for file in frontend.iterdir():
            if file.is_symlink() or not file.is_file() or file.stat().st_size > 4 * 1024**2:
                raise ValueError("invalid_frontend_file")
            shutil.copyfile(file, output / file.name)
        ns = declaration["namespace"]
        title = {"ru": "Журнал компании", "en": "Company journal"}
        group = ns + ".journal"
        permission = ns + ".items.read"
        operations: list[dict[str, Any]] = [{"id": "items-read", "effect": "read"}]
        if declaration["package_version"] == "1.1.0":
            operations.append(
                {
                    "id": "items-create",
                    "effect": "write",
                    "confirmation": {"ru": "Добавить запись в журнал?", "en": "Create journal entry?"},
                }
            )
        contract = {
            k: declaration[k] for k in ("module_id", "namespace", "package_version", "schema_version")
        }
        contract.update(
            runtime="isolated-web-v1",
            bridge_version=1,
            entrypoint="index.html",
            api_sha256=hashlib.sha256((app / RESOURCES[0]).read_bytes()).hexdigest(),
            sdk_sha256=hashlib.sha256((app / RESOURCES[1]).read_bytes()).hexdigest(),
            groups=[{"id": group, "title": {"ru": "Аналитика", "en": "Analysis"}, "order": 220}],
            navigation=[
                {
                    "id": "journal",
                    "group": group,
                    "title": title,
                    "icon": "lucideNetwork",
                    "order": 100,
                    "page": "journal",
                    "permission": permission,
                }
            ],
            pages=[{"id": "journal", "permission": permission, "title": title, "operations": operations}],
        )
        (destination / "module-custom-ui-v1.json").write_bytes(canonical(contract))


def main() -> None:
    parser = argparse.ArgumentParser(description="Сборка примеров PostgreSQL с декларативным UI и без него")
    parser.add_argument("--demo", required=True, choices=DEMOS)
    parser.add_argument("--publisher", required=True)
    parser.add_argument(
        "--suffix", required=True, help="Суффикс модуля и страниц, 1–16 строчных букв ASCII и цифр"
    )
    parser.add_argument("--version", default="1.1.0")
    parser.add_argument("--output", required=True, type=Path, help="Новый каталог результатов")
    parser.add_argument(
        "--metadata-only", action="store_true", help="Сгенерировать только контракты без Docker"
    )
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"))
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--key-id")
    parser.add_argument("--frontend", type=Path)
    args = parser.parse_args()
    if args.frontend and (args.demo != "business" or args.metadata_only):
        parser.error("Для frontend нужна полная сборка business")
    if not args.metadata_only and not (args.platform and args.signing_key and args.key_id):
        parser.error("Для сборки нужны --platform, --signing-key и --key-id")
    try:
        with tempfile.TemporaryDirectory(prefix="xarionix-demo-") as work:
            root = Path(work)
            app = prepare(
                root / "build",
                publisher=args.publisher,
                version=args.version,
                demo=args.demo,
                suffix=args.suffix,
            )
            args.output.mkdir(mode=0o700)
            copy_resources(app, args.output)
            shutil.copyfile(app / "manifest.json", args.output / "manifest.json")
            manifest = load_json((app / "manifest.json").read_bytes())
            result = {
                "module_id": manifest["module"]["id"],
                "namespace": manifest["permissions"]["namespace"],
            }
            if not args.metadata_only:
                archive, distribution = root / "image.tar", root / "distribution"
                image(app, archive, platform=args.platform, version=args.version, schema=1)
                contract = convert(archive, distribution)
                if contract["platform"] != args.platform:
                    raise PackageError("demo_platform_mismatch")
                copy_resources(app, distribution / "payload/resources", args.frontend)
                report = pack(
                    distribution / "payload",
                    app / "manifest.json",
                    args.signing_key,
                    args.publisher,
                    args.key_id,
                    args.output / "runtime.xpkg",
                )
                result["package_sha256"] = report["package_sha256"]
            print(json.dumps(result, sort_keys=True))
    except PackageError as error:
        raise SystemExit(f"Проверка пакета не пройдена ({error})") from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit(
            "Ошибка сборки. Проверьте SDK, Docker, параметры и доступность нового каталога."
        ) from None


if __name__ == "__main__":
    main()
