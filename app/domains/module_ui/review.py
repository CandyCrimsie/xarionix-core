"""Non-executable review of the exact signed resources included in an approval."""

from typing import Any

from app.domains.module_ui.model import CustomUIContract, ModuleUIContract


def sections(row: ModuleUIContract | None) -> dict[str, dict[str, Any]]:
    doc = row.document if row else {}
    result = {
        key: {item["id"]: item for item in doc.get(key, [])}
        for key in ("groups", "navigation", "slots", "pages")
    }
    result["actions"] = {
        f"{page['id']}/{action['id']}": action
        for page in result["pages"].values()
        for action in page.get("actions", [])
    }
    return result


def review(before: ModuleUIContract | None, after: ModuleUIContract | None) -> dict[str, Any]:
    if not before and not after:
        return {}  # Preserve historical approval bytes for API-only packages.
    old, new = sections(before), sections(after)
    changes: dict[str, Any] = {}
    for key in old:
        left, right = old[key], new[key]
        diff = {
            "added": sorted(right.keys() - left.keys()),
            "removed": sorted(left.keys() - right.keys()),
            "changed": sorted(i for i in right.keys() & left.keys() if left[i] != right[i]),
        }
        if any(diff.values()):
            changes[key] = {k: v for k, v in diff.items() if v}

    # IDs alone cannot explain a change from one privilege/operation to another.
    def bindings(data: dict[str, dict[str, Any]]) -> dict[str, str]:
        return {
            k: f"{v.get('operation') or v.get('source') or 'form'} · {v['permission']}"
            for k, v in (data["pages"] | data["actions"]).items()
        }

    previous, current = bindings(old), bindings(new)
    changes["bindings"] = [
        {"id": key, "before": previous.get(key), "after": current.get(key)}
        for key in sorted(previous.keys() | current.keys())
        if previous.get(key) != current.get(key)
    ]
    return {
        "module_ui": {
            "sha256": after.sha256 if after else None,
            "previous_sha256": before.sha256 if before else None,
            "changes": changes,
        }
    }


def summary(row: ModuleUIContract | None) -> dict[str, Any] | None:
    if row is None:
        return None
    doc = row.document
    return {
        "schema_version": doc["schema_version"],
        "sha256": row.sha256,
        "groups": doc.get("groups", []),
        "navigation": doc.get("navigation", []),
        "slots": doc.get("slots", []),
        "pages": [
            {
                **{key: page[key] for key in ("id", "title", "permission", "type")},
                "source": page.get("source"),
                "actions": page.get("actions", []),
            }
            for page in doc.get("pages", [])
        ],
    }


def custom_review(
    before: CustomUIContract | None, after: CustomUIContract | None, manifest: dict[str, Any]
) -> dict[str, Any]:
    if not before and not after:
        return {}

    def indexed(row: CustomUIContract | None) -> dict[str, dict[str, Any]]:
        document = row.document if row else {}
        data = {
            key: {item["id"]: item for item in document.get(key, [])}
            for key in ("groups", "pages", "navigation")
        }
        data["operations"] = {
            f"{page['id']}/{op['id']}": op for page in data["pages"].values() for op in page["operations"]
        }
        return data

    old, new = indexed(before), indexed(after)
    assets = [a for a in manifest["artifacts"] if a["path"].startswith("payload/frontend/")] if after else []
    return {
        "custom_ui": {
            "sha256": after.sha256 if after else None,
            "previous_sha256": before.sha256 if before else None,
            "publisher": manifest["publisher"]["id"],
            "asset_count": len(assets),
            "asset_bytes": sum(a["size"] for a in assets),
            "operations": new["operations"],
            "changes": {
                k: {
                    "added": sorted(new[k].keys() - old[k].keys()),
                    "removed": sorted(old[k].keys() - new[k].keys()),
                    "changed": sorted(i for i in old[k].keys() & new[k].keys() if old[k][i] != new[k][i]),
                }
                for k in old
            },
        }
    }
