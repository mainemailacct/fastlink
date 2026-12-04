import json
import os

import pytest

import core.campaigns as campaigns


@pytest.fixture()
def store(tmp_path, monkeypatch):
    path = tmp_path / "campaigns.json"
    path.write_text('{"default": {"target": "https://base.example/", "theme": "document"}}',
                    encoding="utf-8")
    monkeypatch.setattr(campaigns, "PATH", str(path))
    monkeypatch.setattr(campaigns, "_mtime", None)
    monkeypatch.setattr(campaigns, "_cache", {})
    return path


def test_get_merges_default(store):
    cfg = campaigns.get("missing")
    assert cfg["target"] == "https://base.example/"
    assert campaigns.get("payroll")["target"] == "https://base.example/"


def test_put_writes_valid_json_and_reads_back(store):
    campaigns.put("payroll", {"target": "https://login.example/", "mode": "inline"})
    data = json.loads(store.read_text(encoding="utf-8"))
    assert data["payroll"]["target"] == "https://login.example/"
    assert data["default"]["theme"] == "document"
    assert campaigns.get("payroll")["mode"] == "inline"
    assert not os.path.exists(str(store) + ".tmp")


def test_put_overwrites_without_dropping_other_slugs(store):
    campaigns.put("a", {"target": "https://a.example/"})
    campaigns.put("b", {"target": "https://b.example/"})
    campaigns.put("a", {"target": "https://a2.example/"})
    slugs = campaigns.slugs()
    assert "a" in slugs and "b" in slugs
    assert campaigns.get("a")["target"] == "https://a2.example/"


def test_delete(store):
    campaigns.put("temp", {"target": "https://t.example/"})
    assert campaigns.delete("temp") is True
    assert "temp" not in campaigns.slugs()
    assert campaigns.delete("temp") is False


def test_raw_roundtrip_is_a_copy(store):
    snapshot = campaigns.raw()
    snapshot["default"]["target"] = "https://mutated.example/"
    assert campaigns.get("default")["target"] == "https://base.example/"
