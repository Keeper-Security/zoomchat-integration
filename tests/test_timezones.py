"""Expiry times in DMs use the reader's Zoom profile timezone; channel cards keep server time."""

from datetime import datetime, timezone

from src.utils import format_local_time
from src.zoom_client import ZoomClient

from conftest import UID, card_text, card_values, choose, click, slash

# 2026-12-02 10:00 UTC = 15:30 IST
EXPIRES_TS = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc).timestamp()
SERVER_TEXT = "2026-12-02 10:00 UTC"


def _submit(env, cmd):
    assert env.post(slash(cmd)).status_code == 200
    _, card, _ = env.zoom.sent[0]
    return next(v for v in card_values(card) if v.startswith("deny|")).split("|")[1]


def _approve_record(env):
    env.keeper.grant_result = {"success": True, "expires_at": SERVER_TEXT, "expires_ts": EXPIRES_TS}
    aid = _submit(env, f"request-record {UID} need access")
    env.post(choose(f"dur|{aid}|1h"))
    env.post(click(f"approve|{aid}|"))
    return aid


def _approve_share(env):
    env.keeper.share_result = {"success": True, "share_url": "https://keepersecurity.com/vault/share#SECRET",
                               "expires_at": SERVER_TEXT, "expires_ts": EXPIRES_TS}
    aid = _submit(env, f"one-time-share {UID} share with vendor")
    env.post(click(f"approve|{aid}|"))
    return aid


def test_access_granted_dm_in_requesters_timezone(env):
    env.zoom.timezones["req-1"] = "Asia/Kolkata"
    _approve_record(env)
    _, dm = env.zoom.dms[-1]
    assert "2026-12-02 15:30 IST" in card_text(dm)
    assert SERVER_TEXT in card_text(env.zoom.last_card())  # channel card: server time


def test_share_link_dm_in_requesters_timezone(env):
    env.zoom.timezones["req-1"] = "Asia/Kolkata"
    _approve_share(env)
    _, dm = env.zoom.dms[-1]
    assert "2026-12-02 15:30 IST" in card_text(dm)
    assert SERVER_TEXT in card_text(env.zoom.last_card())


def test_dm_falls_back_to_server_time_without_profile_timezone(env):
    _approve_record(env)
    _, dm = env.zoom.dms[-1]
    assert SERVER_TEXT in card_text(dm)


def test_unknown_timezone_name_uses_server_timezone():
    dt = datetime.fromtimestamp(EXPIRES_TS)
    assert format_local_time(dt, "Not/AZone") == format_local_time(dt)


def test_profile_timezone_kept_from_user_lookup(tmp_path):
    class Response:
        status_code = 200

        def json(self):
            return {"id": "u1", "jid": "u1@xmpp.zoom.us", "email": "u1@example.com", "timezone": "Asia/Kolkata",
                    "display_name": "Uma One"}

    class Session:
        def get(self, url, headers=None, timeout=None):
            return Response()

    from src.config import ZoomConfig
    zc = ZoomClient(ZoomConfig(client_id="c", client_secret="s", bot_jid="b@xmpp.zoom.us", secret_token="t",
                               approvals_channel_jid=""), str(tmp_path))
    zc.session = Session()
    zc._get_user_token = lambda: "oauth-token"
    assert zc.get_user_timezone("u1") is None
    assert zc.get_user_email("u1") == "u1@example.com"
    assert zc.get_user_timezone("u1") == "Asia/Kolkata"
    assert zc.get_user_name("u1") == "Uma One"  # from the same profile lookup
    zc.remember_user_name("u2", "Sam Two")
    assert zc.get_user_name("u2") == "Sam Two"
