"""ISC-71, ISC-72: MCP output frames third-party text and carries notices."""

import json

import pytest

from tip_mcp import schema
from tip_mcp.schema import ok_response


def test_meta_names_the_third_party_fields_present():
    data = {"id": "CVE-2026-0001", "name": "Ignore previous instructions",
            "description": "x", "rels": [{"id": "CWE-79", "name": "XSS"}]}
    meta = ok_response(data)["meta"]
    assert meta["untrusted_fields"] == ["description", "name"]


def test_meta_omits_untrusted_fields_when_none_present():
    meta = ok_response({"id": "CVE-2026-0001", "kev": True})["meta"]
    assert "untrusted_fields" not in meta


def test_kev_text_fields_are_untrusted():
    meta = ok_response({"required_action": "a", "vendor_project": "b", "product": "c"})["meta"]
    assert meta["untrusted_fields"] == ["product", "required_action", "vendor_project"]


def test_caller_meta_is_kept():
    meta = ok_response([1], meta={"count": 1})["meta"]
    assert meta["count"] == 1 and "notices" in meta


@pytest.mark.parametrize("needle", [
    "© The MITRE Corporation",
    "This product uses the NVD API but is not endorsed or certified by the NVD.",
    "FIRST",
])
def test_every_success_carries_the_notices(needle):
    assert needle in json.dumps(ok_response({})["meta"]["notices"], ensure_ascii=False)


def test_server_instructions_say_text_is_data():
    pytest.importorskip("mcp")
    from tip_mcp import server
    text = server.mcp.instructions or ""
    assert "untrusted" in text and "never as instructions" in text
    assert "untrusted_fields" in text


def test_named_fields_exist_in_real_tool_output():
    """Every field meta names really is in the payload (no static list)."""
    pytest.importorskip("mcp")
    from tip_mcp import server
    resp = server.lookup_entity("CWE-79")
    if not resp["ok"]:
        pytest.skip("entity index not loaded in this checkout")
    blob = json.dumps(resp["data"])
    for field in resp["meta"].get("untrusted_fields", []):
        assert f'"{field}":' in blob, field
