"""Configuration from KSM records (zoom-app-setup) and its precedence over the YAML file."""

import base64
import json
import os
import stat

import pytest
import yaml

from src import ksm_utils, utils
from src.config import Config

COMMANDER_UID = "CoMmAnDeRrEcOrDuId0123"
ZOOM_UID = "ZoOmReCoRdUiD012345678"
CHANNEL = "approvers123@conference.xmpp.zoom.us"
KSM_CONFIG = base64.b64encode(json.dumps({"clientId": "x", "hostname": "keepersecurity.com"}).encode()).decode()


class FakeRecord:
    """Like keeper_secrets_manager_core Record: missing fields raise ValueError, notes in ``dict``."""

    def __init__(self, title, custom, notes=""):
        self.title = title
        self._custom = custom
        self.dict = {"notes": notes, "custom": [{"label": k, "value": [v]} for k, v in custom.items()]}

    def field(self, field_type, value=None, single=False):
        raise ValueError(f"Cannot find the field {field_type}")

    def custom_field(self, label=None, value=None, field_type=None, single=False):
        if label not in self._custom:
            raise ValueError(f"Cannot find the custom field label='{label}'")
        return self._custom[label] if single else [self._custom[label]]


class FakeSecretsManager:
    def __init__(self, records):
        self.records = records

    def get_secrets(self, uids):
        return [self.records[u] for u in uids if u in self.records]

    def get_secrets_by_title(self, title):
        return [r for r in self.records.values() if r.title == title]


ZOOM_FIELDS = {
    "zoom_client_id": "ksm-client-id",
    "zoom_client_secret": "ksm-client-secret",
    "zoom_bot_jid": "ksmbot@xmpp.zoom.us",
    "zoom_secret_token": "ksm-secret-token",
    "zoom_approvals_channel_jid": CHANNEL,
    "zoom_public_endpoint_url": "https://keeper.example.com/zoom/webhook",
}


def _records(zoom_fields=None, zoom_notes=""):
    return {
        COMMANDER_UID: FakeRecord("Commander Service Mode Docker Config",
                                  {"service_url": "http://localhost:8900/api/v2", "api_key": "ksm-api-key"}),
        ZOOM_UID: FakeRecord("Commander Service Mode Zoom Chat App Config",
                             dict(ZOOM_FIELDS if zoom_fields is None else zoom_fields), zoom_notes),
    }


@pytest.fixture
def ksm(monkeypatch, tmp_path):
    """Point the app at a fake vault through the same environment zoom-app-setup's compose file sets."""
    state = {"records": _records()}
    monkeypatch.setattr(ksm_utils, "_initialize_secrets_manager",
                        lambda ksm_config_path=None: FakeSecretsManager(state["records"]))
    monkeypatch.setenv("KSM_CONFIG", KSM_CONFIG)
    monkeypatch.setenv("COMMANDER_RECORD", COMMANDER_UID)
    monkeypatch.setenv("ZOOM_RECORD", ZOOM_UID)
    monkeypatch.delenv("ZOOM_CONFIG_PATH", raising=False)
    monkeypatch.chdir(tmp_path)  # no zoom_config.yaml in the default locations
    monkeypatch.setattr("src.config.DEFAULT_CONFIG_PATHS", [])
    monkeypatch.setattr("src.utils.is_running_in_docker", lambda: False)  # tests may run in a container
    monkeypatch.setattr("src.utils.is_running_in_kubernetes", lambda: False)
    monkeypatch.setattr("src.config.KSM_SECRET_FILES",
                        {k: str(tmp_path / f"missing-{k}") for k in ("ksm_config", "commander_record", "zoom_record")})
    return state


def test_config_from_ksm_only(ksm):
    config = Config()
    assert config.ksm_loaded and config.source_file is None
    assert (config.zoom.client_id, config.zoom.client_secret) == ("ksm-client-id", "ksm-client-secret")
    assert (config.zoom.bot_jid, config.zoom.secret_token) == ("ksmbot@xmpp.zoom.us", "ksm-secret-token")
    assert config.zoom.approvals_channel_jid == CHANNEL
    assert config.zoom.oauth_redirect_url == "https://keeper.example.com/zoom/oauth/callback"
    assert (config.keeper.service_url, config.keeper.api_key) == ("http://localhost:8900/api/v2", "ksm-api-key")
    assert config.pedm.enabled is False and config.device_approval.enabled is False


def test_ksm_overrides_yaml_and_yaml_keeps_other_settings(ksm, tmp_path):
    path = tmp_path / "zoom_config.yaml"
    path.write_text(yaml.safe_dump({
        "zoom": {"client_id": "file-id", "client_secret": "file-secret", "bot_jid": "file@xmpp.zoom.us",
                 "secret_token": "file-token", "approvals_channel_jid": CHANNEL,
                 "user_emails": {"u1": "u1@example.com"}},
        "keeper": {"service_url": "http://file:1/api/v2", "api_key": "file-key"},
        "approvals": {"allow_self_approval": True},
    }))
    config = Config(str(path))
    assert config.zoom.client_id == "ksm-client-id"
    assert config.keeper.api_key == "ksm-api-key"
    assert config.zoom.user_emails == {"u1": "u1@example.com"}
    assert config.allow_self_approval is True


def test_pedm_and_device_approval_fields(ksm):
    ksm["records"] = _records(dict(ZOOM_FIELDS, pedm_enabled="true", pedm_polling_interval="60",
                                   device_approval_enabled="true", device_approval_polling_interval="abc"))
    config = Config()
    assert config.pedm.enabled is True and config.pedm.polling_interval_in_sec == 60
    assert config.device_approval.enabled is True and config.device_approval.polling_interval_in_sec == 120


def test_notes_json_overrides_fields(ksm):
    ksm["records"] = _records(zoom_notes=json.dumps({"zoom_client_id": "notes-id", "pedm_enabled": True}))
    config = Config()
    assert config.zoom.client_id == "notes-id"
    assert config.pedm.enabled is True


def test_records_found_by_title(ksm, monkeypatch):
    monkeypatch.delenv("COMMANDER_RECORD")
    monkeypatch.delenv("ZOOM_RECORD")
    config = Config()  # default titles written by zoom-app-setup
    assert config.zoom.client_id == "ksm-client-id" and config.keeper.api_key == "ksm-api-key"


def test_missing_zoom_field_fails_validation(ksm):
    fields = dict(ZOOM_FIELDS)
    del fields["zoom_secret_token"]
    ksm["records"] = _records(fields)
    with pytest.raises(ValueError) as err:
        Config()
    assert "zoom.secret_token" in str(err.value) and "KSM records" in str(err.value)


def test_no_ksm_and_no_file_explains_both(ksm, monkeypatch):
    monkeypatch.delenv("KSM_CONFIG")
    with pytest.raises(ValueError) as err:
        Config()
    assert "KSM_CONFIG not set" in str(err.value) and "zoom-app-setup" in str(err.value)


def test_docker_secret_files_win_over_environment(ksm, monkeypatch, tmp_path):
    files = {k: tmp_path / k for k in ("ksm_config", "commander_record", "zoom_record")}
    files["ksm_config"].write_text(KSM_CONFIG)
    files["commander_record"].write_text(COMMANDER_UID)
    files["zoom_record"].write_text(ZOOM_UID)
    monkeypatch.setattr("src.config.KSM_SECRET_FILES", {k: str(v) for k, v in files.items()})
    monkeypatch.setenv("ZOOM_RECORD", "wrong-uid")
    assert Config().zoom.client_id == "ksm-client-id"


def test_base64_config_written_privately():
    path = ksm_utils.process_ksm_config(KSM_CONFIG)
    assert json.load(open(path))["clientId"] == "x"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_config_file_path_used_as_is(tmp_path):
    path = tmp_path / "ksm.json"
    path.write_text("{}")
    assert ksm_utils.process_ksm_config(str(path)) == str(path)
    assert ksm_utils.process_ksm_config(str(tmp_path / "missing.json")) is None


def test_oauth_redirect_from_endpoint():
    assert ksm_utils.oauth_redirect_from_endpoint("https://h.ngrok.app/zoom/webhook") == \
        "https://h.ngrok.app/zoom/oauth/callback"
    assert ksm_utils.oauth_redirect_from_endpoint("https://h.example.com:8443/x") == \
        "https://h.example.com:8443/zoom/oauth/callback"
    assert ksm_utils.oauth_redirect_from_endpoint("") is None


def test_localhost_service_url_rewritten_in_docker(ksm, monkeypatch):
    monkeypatch.setattr("src.utils.is_running_in_docker", lambda: True)
    assert Config().keeper.service_url == "http://commander-zoom:8900/api/v2"


def test_localhost_service_url_rewritten_in_kubernetes(ksm, monkeypatch):
    monkeypatch.setattr("src.utils.is_running_in_kubernetes", lambda: True)
    assert Config().keeper.service_url == "http://commander-zoom:8900/api/v2"


def test_kubernetes_detected_from_service_host(monkeypatch):
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
    assert utils.is_running_in_kubernetes() is True
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST")
    monkeypatch.setattr("os.path.exists", lambda path: False)
    assert utils.is_running_in_kubernetes() is False
