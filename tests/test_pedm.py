"""PEDM approval cards: polling, posting, Approve / Deny, restarts and back-off."""

import json
import time

from src.approval_store import RETENTION_SECONDS
from src.background import PEDMPoller, open_pedm_store
from src.background.pedm_poller import PEDM_RETENTION_SECONDS
from src.models import CardStatus, PEDMRequest
from src.views import ACTION_PEDM_APPROVE, ACTION_PEDM_DENY, encode_value

from conftest import CHANNEL, REQUESTER, card_text, card_values, click
from test_keeper_client import make_client  # noqa: F401 (fixture)

PEDM_UID = "PeDmApPrOvAlUiD0123456"

COMMAND_LINE = {
    "approval_uid": PEDM_UID,
    "approval_type": "CommandLine",
    "status": "Pending",
    "agent_uid": "AgEnTuId0123456789abcd",
    "account_info": ["Username=jdoe", "Domain=CORP"],
    "application_info": [
        "Description=Superuser do", "FileName=sudo", "FilePath=/usr/bin", "CommandLine=systemctl restart nginx",
    ],
    "justification": json.dumps({"text": "Restart nginx after config change"}),
    "expire_in": 30,
    "created": "2026-11-20T10:00:00Z",
}

ELEVATION = {
    "approval_uid": "ElEvAtIoNuId0123456789",
    "approval_type": "PrivilegeElevation",
    "agent_uid": "AgEnTuId0123456789abcd",
    "account_info": ["Username=asmith"],
    "application_info": ["Description=Windows Command Processor", "FileName=cmd.exe",
                         "FilePath=C:\\Windows\\System32"],
    "justification": "plain text reason",
    "expire_in": 60,
    "created": "2026-11-20T10:00:00Z",
}


def _poller(env):
    return PEDMPoller(env.zoom, env.keeper, env.app.config, env.app.pedm_store, interval=120)


def _post(env, *requests):
    env.keeper.pedm_pending = list(requests)
    assert _poller(env).poll_once() is True


def _cards(env):
    return [content for _, content, _ in env.zoom.sent if content["head"]["text"].startswith("Privilege")]


def _click(env, action, uid=PEDM_UID, user=None):
    event = click(encode_value(action, uid))
    if user:
        event["payload"].update(user)
    env.post(event)


# ----------------------------------------------------------------------
# Posting
# ----------------------------------------------------------------------

def test_new_request_posts_card_to_approvals_channel(env):
    _post(env, COMMAND_LINE)
    assert len(env.zoom.sent) == 1
    to_jid, card, _ = env.zoom.sent[0]
    assert to_jid == CHANNEL
    text = card_text(card)
    for expected in ("Privilege Elevation Approval Request", "jdoe", PEDM_UID, "CommandLine",
                     "sudo", "/usr/bin", "systemctl restart nginx", "Superuser do",
                     "Restart nginx after config change", "AgEnTuId0123456789abcd"):
        assert expected in text, expected
    assert card_values(card) == [encode_value(ACTION_PEDM_APPROVE, PEDM_UID),
                                 encode_value(ACTION_PEDM_DENY, PEDM_UID)]
    stored = env.app.pedm_store.get(PEDM_UID)
    assert stored.message_id == "msg-1"
    assert (stored.account_id, stored.user_jid) == ("acct-1", "owner-1@xmpp.zoom.us")


def test_privilege_elevation_card_shows_full_path(env):
    _post(env, ELEVATION)
    text = card_text(_cards(env)[0])
    assert "Full Path" in text
    assert json.dumps("C:\\Windows\\System32\\cmd.exe")[1:-1] in text
    assert "plain text reason" in text


def test_same_request_is_posted_once(env):
    _post(env, COMMAND_LINE)
    _post(env, COMMAND_LINE)
    assert len(_cards(env)) == 1


def test_restart_does_not_repost(env):
    """Gap 1: posted cards are persisted, so a new process doesn't post them again."""
    _post(env, COMMAND_LINE)
    env.app.pedm_store = open_pedm_store(env.app.config.data_dir)
    _post(env, COMMAND_LINE, ELEVATION)
    assert [c["body"][0]["sections"][0]["items"][1]["value"] for c in _cards(env)] == [
        PEDM_UID, ELEVATION["approval_uid"]]


def test_card_still_works_after_restart(env):
    _post(env, COMMAND_LINE)
    env.app.pedm_store = open_pedm_store(env.app.config.data_dir)
    _click(env, ACTION_PEDM_APPROVE)
    assert env.keeper.pedm_actions == [("approve", PEDM_UID)]
    assert "Approved by Avery Approver" in card_text(env.zoom.last_card())


def test_not_posted_without_oauth_token_and_retried(env):
    env.zoom.app_owner = None
    _post(env, COMMAND_LINE)
    assert _cards(env) == []
    assert env.app.pedm_store.get(PEDM_UID) is None
    env.zoom.app_owner = ("acct-1", "owner-1@xmpp.zoom.us")
    _post(env, COMMAND_LINE)
    assert len(_cards(env)) == 1


def test_commander_failure_keeps_cards(env):
    _post(env, COMMAND_LINE)
    env.keeper.pedm_pending = None
    assert _poller(env).poll_once() is False
    assert env.app.pedm_store.get(PEDM_UID).gone_at is None


def test_request_resolved_elsewhere_keeps_card_until_clicked(env):
    _post(env, COMMAND_LINE)
    _post(env)  # no longer pending
    assert env.app.pedm_store.get(PEDM_UID).gone_at is not None
    env.keeper.pedm_result = {"success": False, "error": "Approval request does not exist",
                              "already_processed": True}
    _click(env, ACTION_PEDM_APPROVE)
    card = env.zoom.last_card()
    assert "Already processed (approved/denied elsewhere)" in card_text(card)
    assert "Checked by Avery Approver" in card_text(card)
    assert card_values(card) == []


def test_listed_again_is_not_reposted(env):
    _post(env, COMMAND_LINE)
    _post(env)
    _post(env, COMMAND_LINE)
    assert len(_cards(env)) == 1
    assert env.app.pedm_store.get(PEDM_UID).gone_at is None


def test_pedm_cards_kept_7_days_not_30():
    assert PEDM_RETENTION_SECONDS == 7 * 24 * 3600 < RETENTION_SECONDS


def test_unclicked_card_dropped_7_days_after_it_left_the_list(env):
    _post(env, COMMAND_LINE)
    _post(env)
    store = env.app.pedm_store
    with store.locked(PEDM_UID) as request:
        request.gone_at = time.time() - PEDM_RETENTION_SECONDS + 60
        store.save(request)
    _post(env)
    assert store.get(PEDM_UID) is not None  # just under 7 days: kept
    with store.locked(PEDM_UID) as request:
        request.gone_at = time.time() - PEDM_RETENTION_SECONDS - 1
        store.save(request)
    _post(env)
    assert store.get(PEDM_UID) is None


def test_resolved_card_dropped_after_7_days(env, monkeypatch):
    _post(env, COMMAND_LINE)
    _click(env, ACTION_PEDM_APPROVE)
    store = env.app.pedm_store
    resolved_at = time.time()
    monkeypatch.setattr(time, "time", lambda: resolved_at + PEDM_RETENTION_SECONDS + 1)
    _post(env, ELEVATION)  # any save prunes the file
    assert store.get(PEDM_UID) is None
    reloaded = json.load(open(store.path))
    assert list(reloaded) == [ELEVATION["approval_uid"]]


def test_access_requests_still_kept_30_days(env):
    assert env.app.store.retention_seconds == RETENTION_SECONDS


# ----------------------------------------------------------------------
# Approve / Deny
# ----------------------------------------------------------------------

def test_approve(env):
    _post(env, COMMAND_LINE)
    _click(env, ACTION_PEDM_APPROVE)
    assert env.keeper.pedm_actions == [("approve", PEDM_UID)]
    message_id, card = env.zoom.edits[-1]
    assert message_id == "msg-1"
    assert "Approved by Avery Approver" in card_text(card)
    assert card_values(card) == []
    assert env.app.pedm_store.get(PEDM_UID).status == CardStatus.APPROVED


def test_deny(env):
    _post(env, COMMAND_LINE)
    _click(env, ACTION_PEDM_DENY)
    assert env.keeper.pedm_actions == [("deny", PEDM_UID)]
    assert "Denied by Avery Approver" in card_text(env.zoom.last_card())
    assert env.app.pedm_store.get(PEDM_UID).status == CardStatus.DENIED


def test_failure_shows_error_and_removes_buttons(env):
    _post(env, COMMAND_LINE)
    env.keeper.pedm_result = {"success": False, "error": "agent offline"}
    _click(env, ACTION_PEDM_DENY)
    card = env.zoom.last_card()
    assert "Denial failed" in card_text(card) and "agent offline" in card_text(card)
    assert card_values(card) == []


def test_second_click_does_not_run_command_again(env):
    _post(env, COMMAND_LINE)
    _click(env, ACTION_PEDM_APPROVE)
    _click(env, ACTION_PEDM_DENY)
    assert env.keeper.pedm_actions == [("approve", PEDM_UID)]
    assert "already processed" in card_text(env.zoom.ephemerals_for("app-1@xmpp.zoom.us")[-1])


def test_no_self_approval_check(env):
    """The PEDM requester is an endpoint account, so any channel member can act."""
    _post(env, COMMAND_LINE)
    _click(env, ACTION_PEDM_APPROVE, user=REQUESTER)
    assert env.keeper.pedm_actions == [("approve", PEDM_UID)]


def test_unknown_request(env):
    _click(env, ACTION_PEDM_APPROVE)
    assert env.keeper.pedm_actions == []
    assert "no longer available" in card_text(env.zoom.ephemerals_for("app-1@xmpp.zoom.us")[-1])


# ----------------------------------------------------------------------
# Polling loop
# ----------------------------------------------------------------------

def test_backoff_doubles_and_is_capped(env):
    """Gap 2: failures slow polling down instead of stopping it."""
    poller = _poller(env)
    assert [poller.next_delay(n) for n in range(6)] == [120, 120, 240, 480, 960, 1800]
    assert poller.next_delay(50) == 1800


def test_loop_keeps_polling_after_failures(env, monkeypatch):
    poller = _poller(env)
    calls = []
    outcomes = iter([RuntimeError("boom"), False, False, False, True])

    def fake_poll():
        calls.append(1)
        outcome = next(outcomes, None)
        if outcome is None:
            poller._stop.set()
            return True
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    delays = []
    monkeypatch.setattr(poller, "poll_once", fake_poll)
    monkeypatch.setattr(poller._stop, "wait", lambda seconds: delays.append(seconds))
    poller._poll_loop()
    assert len(calls) == 6  # did not stop after 3 failures
    assert delays[:5] == [120, 240, 480, 960, 120]


# ----------------------------------------------------------------------
# Commander commands
# ----------------------------------------------------------------------

def test_commander_list_runs_sync_first(make_client):  # noqa: F811
    client = make_client(results={"epm approval list": {"status": "success", "data": [COMMAND_LINE]}})
    assert client.get_pending_pedm_requests() == [COMMAND_LINE]
    assert client.session.commands == ["epm sync-down", "epm approval list --type pending --format=json"]


def test_commander_list_none_means_no_requests(make_client):  # noqa: F811
    client = make_client(results={"epm approval list": {"status": "success", "data": None}})
    assert client.get_pending_pedm_requests() == []


def test_commander_list_error_returns_none(make_client):  # noqa: F811
    client = make_client(results={"epm approval list": {"status": "error", "error": "not allowed"}})
    assert client.get_pending_pedm_requests() is None


def test_commander_approve_and_already_processed(make_client):  # noqa: F811
    client = make_client()
    assert client.approve_pedm_request(PEDM_UID) == {"success": True}
    assert client.session.commands == [f"epm approval action --approve {PEDM_UID}"]

    client = make_client(results={"epm approval action": {
        "status": "error", "error": "Approval request does not exist or cannot be modified"}})
    result = client.deny_pedm_request(PEDM_UID)
    assert result["already_processed"] is True
    assert client.session.commands == [f"epm approval action --deny {PEDM_UID}"]


def test_commander_rejected_epm(make_client):  # noqa: F811
    client = make_client(submit_status=403)
    assert client.get_pending_pedm_requests() is None
    result = client.approve_pedm_request(PEDM_UID)
    assert result["success"] is False and "allowlist" in result["error"]


def test_parse_commander_entry():
    request = PEDMRequest.from_commander(COMMAND_LINE)
    assert (request.username, request.file_name, request.file_path, request.command) == (
        "jdoe", "sudo", "/usr/bin", "systemctl restart nginx")
    assert request.justification == "Restart nginx after config change"
    assert request.expires_datetime.isoformat() == "2026-11-20T10:30:00+00:00"
    assert PEDMRequest.from_commander(ELEVATION).full_path == "C:\\Windows\\System32\\cmd.exe"


def test_pedm_config_defaults(env):
    assert env.app.config.pedm.enabled is False
    assert env.app.config.pedm.polling_interval_in_sec == 120
