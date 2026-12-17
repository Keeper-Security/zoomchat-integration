"""Cloud SSO device approval cards: polling, posting, Approve / Deny and Commander commands."""

from src.background import DeviceApprovalPoller, open_device_store
from src.models import CardStatus
from src.views import ACTION_DEVICE_APPROVE, ACTION_DEVICE_DENY, encode_value

from conftest import CHANNEL, card_text, card_values, click
from test_keeper_client import make_client  # noqa: F401 (fixture)

DEVICE_ID = "0a1b2c3d4e5f60718293"

DEVICE = {
    "date": "2026-11-23 06:21:19",
    "email": "jane@example.com",
    "device_id": DEVICE_ID,
    "device_name": "Chrome on macOS",
    "device_type": "Browser",
    "ip_address": "203.0.113.7",
    "client_version": "w17.3.1",
    "location": "Pune, India",
}

OTHER = dict(DEVICE, device_id="ffeeddccbbaa99887766", email="sam@example.com", device_name="iPhone")


def _poller(env):
    return DeviceApprovalPoller(env.zoom, env.keeper, env.app.config, env.app.device_store, interval=120)


def _post(env, *devices):
    env.keeper.devices_pending = list(devices)
    assert _poller(env).poll_once() is True


def _cards(env):
    return [content for _, content, _ in env.zoom.sent if content["head"]["text"].startswith("Cloud SSO")]


def _click(env, action, device_id=DEVICE_ID):
    env.post(click(encode_value(action, device_id)))


# ----------------------------------------------------------------------
# Posting
# ----------------------------------------------------------------------

def test_new_device_posts_card(env):
    _post(env, DEVICE)
    assert len(env.zoom.sent) == 1
    to_jid, card, _ = env.zoom.sent[0]
    assert to_jid == CHANNEL
    text = card_text(card)
    for expected in ("Cloud SSO Device Approval Request", "jane@example.com", DEVICE_ID, "Chrome on macOS",
                     "Browser", "w17.3.1", "203.0.113.7", "Pune, India", "2026-11-23 06:21:19 UTC"):
        assert expected in text, expected
    assert card_values(card) == [encode_value(ACTION_DEVICE_APPROVE, DEVICE_ID),
                                 encode_value(ACTION_DEVICE_DENY, DEVICE_ID)]
    assert "Approve Device" in text and "Deny Device" in text


def test_location_left_out_when_missing(env):
    _post(env, dict(DEVICE, location=""))
    assert "Location" not in card_text(_cards(env)[0])


def test_same_device_posted_once_and_not_after_restart(env):
    _post(env, DEVICE)
    _post(env, DEVICE)
    env.app.device_store = open_device_store(env.app.config.data_dir)
    _post(env, DEVICE, OTHER)
    assert len(_cards(env)) == 2


def test_device_asking_again_after_denial_gets_new_card(env):
    """The device ID is reused for a new request; only the request date changes."""
    _post(env, DEVICE)
    _click(env, ACTION_DEVICE_DENY)
    _post(env, DEVICE)  # stale entry from a list fetched before the click
    assert len(_cards(env)) == 1
    _post(env, dict(DEVICE, date="2026-11-23 07:00:00"))
    assert len(_cards(env)) == 2
    stored = env.app.device_store.get(DEVICE_ID)
    assert stored.status == CardStatus.PENDING and stored.message_id == "msg-2"


def test_commander_failure_keeps_cards(env):
    _post(env, DEVICE)
    env.keeper.devices_pending = None
    assert _poller(env).poll_once() is False
    assert env.app.device_store.get(DEVICE_ID).gone_at is None


def test_not_posted_without_oauth_token(env):
    env.zoom.app_owner = None
    _post(env, DEVICE)
    assert _cards(env) == []


# ----------------------------------------------------------------------
# Approve / Deny
# ----------------------------------------------------------------------

def test_approve(env):
    _post(env, DEVICE)
    _click(env, ACTION_DEVICE_APPROVE)
    assert env.keeper.device_actions == [("approve", DEVICE_ID)]
    card = env.zoom.last_card()
    assert "Approved by Avery Approver" in card_text(card)
    assert card_values(card) == []
    assert env.app.device_store.get(DEVICE_ID).status == CardStatus.APPROVED


def test_deny(env):
    _post(env, DEVICE)
    _click(env, ACTION_DEVICE_DENY)
    assert env.keeper.device_actions == [("deny", DEVICE_ID)]
    assert "Denied by Avery Approver" in card_text(env.zoom.last_card())


def test_already_processed(env):
    _post(env, DEVICE)
    env.keeper.device_result = {"success": False, "error": "No matching devices found", "already_processed": True}
    _click(env, ACTION_DEVICE_APPROVE)
    assert "Already processed (approved/denied elsewhere)" in card_text(env.zoom.last_card())


def test_failure_shows_error(env):
    _post(env, DEVICE)
    env.keeper.device_result = {"success": False, "error": "Commander did not approve the device"}
    _click(env, ACTION_DEVICE_APPROVE)
    card = env.zoom.last_card()
    assert "Approval failed" in card_text(card) and "did not approve" in card_text(card)


def test_second_click_runs_once(env):
    _post(env, DEVICE)
    _click(env, ACTION_DEVICE_APPROVE)
    _click(env, ACTION_DEVICE_DENY)
    assert env.keeper.device_actions == [("approve", DEVICE_ID)]
    assert "already processed" in card_text(env.zoom.ephemerals_for("app-1@xmpp.zoom.us")[-1])


def test_pedm_and_device_buttons_use_their_own_cards(env):
    _post(env, DEVICE)
    env.post(click(encode_value("pedmok", DEVICE_ID)))
    assert env.keeper.device_actions == [] and env.keeper.pedm_actions == []


# ----------------------------------------------------------------------
# Commander commands
# ----------------------------------------------------------------------

LIST = "device-approve --reload --format=json"


def test_list(make_client):  # noqa: F811
    client = make_client(results={"device-approve --reload --format": {"status": "success", "data": [DEVICE]}})
    assert client.get_pending_device_approvals() == [DEVICE]
    assert client.session.commands == [LIST]


def test_list_with_nothing_pending(make_client):  # noqa: F811
    """device-approve only logs "There are no pending devices"; Service Mode reports that as invalid JSON."""
    client = make_client(results={"device-approve --reload --format": {
        "status": "error", "command": "device-approve --reload", "data": None, "error": "Invalid JSON response"}})
    assert client.get_pending_device_approvals() == []


def test_list_failure_is_not_treated_as_empty(make_client):  # noqa: F811
    client = make_client(results={"device-approve --reload --format": {"status": "error", "error": "Not an admin"}})
    assert client.get_pending_device_approvals() is None
    assert make_client(submit_status=403).get_pending_device_approvals() is None


def test_approve_confirms_device_is_gone(make_client):  # noqa: F811
    client = make_client(results={
        "device-approve --reload --approve": {"status": "success", "message": "Command executed successfully but produced no output"},
        "device-approve --reload --format": {"status": "success", "data": [OTHER]},
    })
    assert client.approve_device(DEVICE_ID) == {"success": True}
    assert client.session.commands == [f"device-approve --reload --approve {DEVICE_ID}", LIST]


def test_silent_skip_is_reported_as_failure(make_client):  # noqa: F811
    """Commander skips a device it can't approve without an error; it is then still pending."""
    client = make_client(results={
        "device-approve --reload --approve": {"status": "success", "message": "Command executed successfully but produced no output"},
        "device-approve --reload --format": {"status": "success", "data": [DEVICE]},
    })
    result = client.approve_device(DEVICE_ID)
    assert result["success"] is False and "still waiting for approval" in result["error"]
    assert "encryption key" in result["error"]


def test_already_processed_messages(make_client):  # noqa: F811
    for message in ("There are no pending devices to approve", "No matching devices found"):
        client = make_client(results={"device-approve --reload --deny": {"status": "success", "message": message}})
        result = client.deny_device(DEVICE_ID)
        assert result["already_processed"] is True, message
        assert client.session.commands == [f"device-approve --reload --deny {DEVICE_ID}"]


def test_approve_reloads_so_a_device_handled_elsewhere_is_not_approved_again(make_client):  # noqa: F811
    """Approved in the Admin Console after the last poll: the reload no longer lists it."""
    client = make_client(results={"device-approve --reload --approve": {
        "status": "success", "message": "There are no pending devices to approve"}})
    result = client.approve_device(DEVICE_ID)
    assert result["success"] is False and result["already_processed"] is True
    assert client.session.commands == [f"device-approve --reload --approve {DEVICE_ID}"]  # no second check needed


def test_cannot_approve_message(make_client):  # noqa: F811
    client = make_client(results={"device-approve --reload --approve": {
        "status": "success",
        "message": 'User(s) "jane@example.com" have no accepted account transfers or did not share encryption key'}})
    result = client.approve_device(DEVICE_ID)
    assert result["success"] is False and "account transfers" in result["error"]


def test_invalid_device_id_not_sent(make_client):  # noqa: F811
    client = make_client()
    assert client.approve_device("abc; rm -rf /")["success"] is False
    assert client.session.commands == []


def test_device_config_defaults(env):
    assert env.app.config.device_approval.enabled is False
    assert env.app.config.device_approval.polling_interval_in_sec == 120


# ----------------------------------------------------------------------
# Start offset from the PEDM poller
# ----------------------------------------------------------------------

def test_first_poll_waits_for_initial_delay(env, monkeypatch):
    poller = _poller(env)
    waits, polls = [], []

    def wait(seconds):
        waits.append(seconds)
        poller._stop.set()  # stop after the first wait
        return True

    monkeypatch.setattr(poller._stop, "wait", wait)
    monkeypatch.setattr(poller, "poll_once", lambda: polls.append(1) or True)
    poller._poll_loop(initial_delay=60)
    assert waits == [60] and polls == []  # stopped during the delay: no poll


def test_poll_after_initial_delay(env, monkeypatch):
    poller = _poller(env)
    waits, polls = [], []

    def wait(seconds):
        waits.append(seconds)
        if len(waits) > 1:
            poller._stop.set()
        return False

    monkeypatch.setattr(poller._stop, "wait", wait)
    monkeypatch.setattr(poller, "poll_once", lambda: polls.append(1) or True)
    poller._poll_loop(initial_delay=60)
    assert waits == [60, 120] and polls == [1]


def _start_app(env, monkeypatch, pedm, device):
    env.app.config._data["pedm"] = {"enabled": pedm}
    env.app.config._data["device_approval"] = {"enabled": device}
    started = {}
    monkeypatch.setattr(env.app.pedm_poller, "start", lambda initial_delay=0: started.update(pedm=initial_delay))
    monkeypatch.setattr(env.app.device_poller, "start", lambda initial_delay=0: started.update(device=initial_delay))
    monkeypatch.setattr("waitress.serve", lambda *a, **k: None)
    monkeypatch.setattr(env.app.pedm_poller, "stop", lambda: None)
    monkeypatch.setattr(env.app.device_poller, "stop", lambda: None)
    env.app.start()
    return started


def test_device_poller_starts_half_an_interval_after_pedm(env, monkeypatch):
    assert _start_app(env, monkeypatch, pedm=True, device=True) == {"pedm": 0, "device": 60}


def test_device_poller_starts_at_once_without_pedm(env, monkeypatch):
    assert _start_app(env, monkeypatch, pedm=False, device=True) == {"device": 0}
