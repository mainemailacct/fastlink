import base64
import json

import pytest

import app as app_module
import config
import core.campaigns as campaigns

AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:t").decode()}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    camp = tmp_path / "campaigns.json"
    camp.write_text('{"default": {"target": "https://base.example/"}}', encoding="utf-8")
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "db.sqlite3"))
    monkeypatch.setattr(config, "CAMPAIGNS_PATH", str(camp))
    monkeypatch.setattr(config, "ADMIN_PASS", "t")
    monkeypatch.setattr(config, "ADMIN_PATH", "admin-test")
    monkeypatch.setattr(config, "TRUST_PROXY", False)
    monkeypatch.setattr(config, "ENABLE_IP_INTEL", False)
    monkeypatch.setattr(campaigns, "PATH", str(camp))
    monkeypatch.setattr(campaigns, "_mtime", None)
    monkeypatch.setattr(campaigns, "_cache", {})
    application = app_module.create_app()
    application.config.update(TESTING=True)
    return application.test_client(), camp


def post(client, path, payload):
    return client.post(path, data=json.dumps(payload), headers=AUTH,
                       content_type="application/json")


def test_requires_auth(client):
    c, _ = client
    assert c.get("/admin-test/api/campaigns").status_code == 401


def test_create_and_read(client):
    c, camp = client
    body = {"slug": "offer", "mode": "redirect", "target": "https://login.example/"}
    assert post(c, "/admin-test/api/campaign", body).status_code == 200
    saved = json.loads(camp.read_text(encoding="utf-8"))
    assert saved["offer"]["target"] == "https://login.example/"
    assert campaigns.get("offer")["difficulty"] == config.POW_DEFAULT_DIFFICULTY
    got = c.get("/admin-test/api/campaigns", headers=AUTH).get_json()
    assert "offer" in got


def test_update_keeps_other_fields(client):
    c, _ = client
    post(c, "/admin-test/api/campaign", {"slug": "offer", "target": "https://a.example/",
                                         "title": "Hello", "min_age": 60})
    post(c, "/admin-test/api/campaign", {"slug": "offer", "target": "https://b.example/"})
    got = c.get("/admin-test/api/campaigns", headers=AUTH).get_json()
    assert got["offer"]["target"] == "https://b.example/"
    assert got["offer"]["title"] == "Hello"
    assert got["offer"]["min_age"] == 60


@pytest.mark.parametrize("payload,needle", [
    ({"slug": "Bad Slug!", "target": "https://x.example/"}, "slug"),
    ({"slug": "ok", "target": "ftp://x"}, "target"),
    ({"slug": "ok", "target": "https://x.example/", "mode": "nope"}, "mode"),
    ({"slug": "ok", "target": "https://x.example/", "difficulty": 99}, "difficulty"),
    ({"slug": "ok", "target": "https://x.example/", "min_age": -1}, "min_age"),
])
def test_validation_errors(client, payload, needle):
    c, _ = client
    r = post(c, "/admin-test/api/campaign", payload)
    assert r.status_code == 400
    assert any(needle in e for e in r.get_json()["errors"])


def test_non_object_body(client):
    c, _ = client
    r = c.post("/admin-test/api/campaign", data='"x"', headers=AUTH,
               content_type="application/json")
    assert r.status_code == 400


def test_delete(client):
    c, _ = client
    post(c, "/admin-test/api/campaign", {"slug": "gone", "target": "https://x.example/"})
    assert post(c, "/admin-test/api/campaign/delete", {"slug": "gone"}).status_code == 200
    assert post(c, "/admin-test/api/campaign/delete", {"slug": "gone"}).status_code == 404
    assert "gone" not in c.get("/admin-test/api/campaigns", headers=AUTH).get_json()

