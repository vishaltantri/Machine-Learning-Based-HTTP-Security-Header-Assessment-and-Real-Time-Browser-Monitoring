import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from backend.main import EXTENSION_ID, EXTENSION_ORIGIN

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "extension"


def extension_id_from_key(key_b64: str) -> str:
    der = base64.b64decode(key_b64)
    digest = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(char, 16)) for char in digest)


def test_manifest_is_mv3_and_pins_the_extension_origin():
    manifest = json.loads((EXTENSION / "manifest.json").read_text())
    assert manifest["manifest_version"] == 3
    assert manifest["background"] == {
        "service_worker": "background.js",
        "type": "module",
    }
    assert manifest["action"]["default_popup"] == "popup.html"
    assert {"webRequest", "storage"}.issubset(set(manifest["permissions"]))
    assert "blocking" not in manifest["permissions"]
    assert set(manifest["host_permissions"]) == {"http://*/*", "https://*/*"}
    assert extension_id_from_key(manifest["key"]) == EXTENSION_ID
    assert EXTENSION_ORIGIN == f"chrome-extension://{EXTENSION_ID}"


def test_extension_files_exist():
    for name in [
        "background.js",
        "popup.html",
        "popup.js",
        "popup.css",
        "lib/extract.js",
        "lib/popup-message.js",
    ]:
        assert (EXTENSION / name).is_file(), name


def test_untrusted_text_is_not_rendered_as_html():
    for name in [
        "background.js",
        "popup.js",
        "lib/extract.js",
        "lib/popup-message.js",
    ]:
        source = (EXTENSION / name).read_text()
        assert "innerHTML" not in source, name
        assert "insertAdjacentHTML" not in source, name
        assert "eval(" not in source, name


@pytest.mark.skipif(shutil.which("node") is None, reason="node is needed for extension tests")
def test_extension_javascript_tests():
    test_files = sorted((EXTENSION / "tests").glob("*.test.mjs"))
    assert test_files
    result = subprocess.run(
        ["node", "--test", *(str(path) for path in test_files)],
        cwd=EXTENSION,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
