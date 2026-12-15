import pytest

from app.domains.module_ui.custom import inventory
from app.domains.packages.codec import PackageError
from app.domains.packages.schema import Artifact


def asset(name: str, size: int = 10) -> Artifact:
    return Artifact(path="payload/frontend/" + name, size=size, sha256="0" * 64)


def test_entry():
    assert set(inventory([asset("index.html"), asset("main.js"), asset("assets/font.woff2")])) == {
        "index.html",
        "main.js",
        "assets/font.woff2",
    }


@pytest.mark.parametrize(
    "name",
    [
        "evil.php",
        "extra.html",
        "main.js.map",
        "icon.svg",
        "MAIN.js",
        "a/" * 7 + "chunk.js",
        "data.json",
        "x.php.js",
    ],
)
def test_invalid(name):
    with pytest.raises(PackageError):
        inventory([asset("index.html"), asset("main.js"), asset(name)])


@pytest.mark.parametrize(
    "extras",
    [
        [asset("big.js", 4194305)],
        [asset(f"a{i}.js", 4194304) for i in range(4)],
        [asset(f"a{i}.css") for i in range(127)],
    ],
)
def test_limits(extras):
    with pytest.raises(PackageError):
        inventory([asset("index.html"), asset("main.js"), *extras])
