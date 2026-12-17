"""End-to-end tests for /keeper request-record through the webhook endpoint."""

from src.models import NSFPermissionRole, PermissionLevel, RequestStatus
from src.utils import parse_command_text
from src.zoom_client import url_validation_response

from conftest import (
    APPROVER, CHANNEL, NSF_UID, PAM_UID, REQUESTER, UID,
    card_text, card_values, choose, click, slash, submit,
)


def _form_inputs(card):
    """``action_id -> value`` of the text inputs on a form card."""
    items = [i for section in card["body"] for i in section.get("sections", [section])]
    return {i["action_id"]: i["value"] for i in items if i["type"] == "plain_text_input"}


def _form_submit(button, identifier, justification, user=REQUESTER):
    items = [{"actionItem": {"text": "Submit Request", "value": button}},
             {"plain_text_input": {"action_id": "rq_identifier", "value": identifier}},
             {"plain_text_input": {"action_id": "rq_justification", "value": justification}}]
    # Zoom's form submit has no user name
    return {"event": "chat_message.submit",
            "payload": {"account_id": "acct-1", "operator_id": user["userId"],
                        "object": {"bot_msg_id": "msg-9", "to_jid": user["userJid"], "user_jid": user["userJid"],
                                   "submit_items": items}}}


def _submit(env, cmd):
    if not cmd.startswith("request-"):
        cmd = f"request-record {cmd}"
    assert env.post(slash(cmd)).status_code == 200
    channel, card, _ = env.zoom.sent[0]
    assert channel == CHANNEL
    aid = next(v for v in card_values(card) if v.startswith("deny|")).split("|")[1]
    return aid, card


# ----------------------------------------------------------------------
# Webhook security
# ----------------------------------------------------------------------

def test_url_validation(env):
    resp = env.post({"event": "endpoint.url_validation", "payload": {"plainToken": "abc"}})
    assert resp.status_code == 200
    assert resp.get_json() == url_validation_response("test-secret-token", "abc")


def test_rejects_bad_signature(env):
    resp = env.post(slash(f"{UID} need it"), secret="wrong")
    assert resp.status_code == 401
    assert env.zoom.sent == []


def test_rejects_missing_signature(env):
    resp = env.client.post("/zoom/webhook", json=slash(f"{UID} need it"))
    assert resp.status_code == 401


# ----------------------------------------------------------------------
# Command validation
# ----------------------------------------------------------------------

def test_empty_command_shows_usage(env):
    env.post(slash(""))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert "request-record" in card_text(msg) and "request-folder" in card_text(msg)


def test_missing_justification_opens_form(env):
    env.post(slash(f"request-record {UID}"))
    to_jid, card, _ = env.zoom.sent[-1]
    assert to_jid == REQUESTER["userJid"]  # in the user's 1:1 chat, not the channel
    assert card["settings"] == {"form": True} and card["head"]["text"] == "Record Access Request"
    inputs = _form_inputs(card)
    assert inputs["rq_identifier"] == UID and inputs["rq_justification"] == ""


def test_unknown_uid(env):
    env.post(slash("request-record ZZZZZZZZZZZZZZZZZZZZZZ need it"))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert "Record Not Found" in card_text(msg)
    assert msg["head"]["text"] == "Record Access Request"
    note = msg["body"][0]
    assert (note["type"], note["level"], note["text"]) == ("alert", "ERROR", "Record Not Found")


def test_missing_justification_posts_no_approval_card(env):
    env.post(slash(f"request-record {UID}"))
    assert [to for to, _, _ in env.zoom.sent] == [REQUESTER["userJid"]]
    assert env.zoom.ephemerals_for(REQUESTER["userJid"]) == []


def test_missing_uid_opens_empty_form(env):
    env.post(slash("request-record"))
    to_jid, card, _ = env.zoom.sent[-1]
    assert to_jid == REQUESTER["userJid"]
    assert _form_inputs(card) == {"rq_identifier": "", "rq_justification": ""}
    assert "rqsubmit||record" in card_values(card)


def test_quoted_description_without_justification_is_prefilled(env):
    env.post(slash('request-record "prod db"'))
    assert _form_inputs(env.zoom.sent[-1][1])["rq_identifier"] == "prod db"


def test_form_submit_posts_approval_card(env):
    env.post(slash("request-record"))
    env.post(_form_submit("rqsubmit||record", UID, "Need it for JIRA-1"))
    channel, card, _ = env.zoom.sent[-1]
    assert channel == CHANNEL and any(v.startswith("approve|") for v in card_values(card))
    assert "Need it for JIRA-1" in card_text(card)
    # Title shows the name (kept from the slash command), the Requester field the email; never the JID
    assert card["head"]["sub_head"]["text"] == f"from {REQUESTER['userName']}"
    assert "riley@example.com" in card_text(card) and REQUESTER["userJid"] not in card_text(card)
    # The form is replaced with the confirmation; no extra DM
    assert "Request Submitted" in env.zoom.last_card()["head"]["text"]
    assert env.zoom.ephemerals_for(REQUESTER["userJid"]) == []


def test_form_submit_accepts_quoted_description(env):
    env.post(_form_submit("rqsubmit||record", '"prod db"', "migration"))
    channel, card, _ = env.zoom.sent[-1]
    assert channel == CHANNEL
    assert env.store.get(next(v for v in card_values(card) if v.startswith("deny|")).split("|")[1]).identifier == "prod db"


def test_form_submit_missing_justification_redraws_form(env):
    env.post(_form_submit("rqsubmit||record", UID, " "))
    card = env.zoom.last_card()
    assert card["settings"] == {"form": True} and "Justification required" in card_text(card)
    assert _form_inputs(card)["rq_identifier"] == UID  # what was typed is kept
    assert env.zoom.sent == []


def test_form_submit_unknown_uid_shows_error_on_form(env):
    env.post(_form_submit("rqsubmit||record", "ZZZZZZZZZZZZZZZZZZZZZZ", "need it"))
    card = env.zoom.last_card()
    assert card["settings"] == {"form": True} and "Record Not Found" in card_text(card)
    assert _form_inputs(card) == {"rq_identifier": "ZZZZZZZZZZZZZZZZZZZZZZ", "rq_justification": "need it"}
    assert env.zoom.sent == []


def test_form_cancel(env):
    env.post(slash("request-record"))
    env.post(click("rqcancel||record", user=REQUESTER))
    card = env.zoom.last_card()
    assert "Request cancelled" in card_text(card) and card["head"]["text"] == "Record Access Request"


def test_parse_command_text():
    assert parse_command_text('"prod db" fix bug') == ("prod db", "fix bug")
    assert parse_command_text('“prod db” fix bug') == ("prod db", "fix bug")
    assert parse_command_text(f"`{UID}` ticket-1") == (UID, "ticket-1")
    assert parse_command_text("single") == ("single", "")


def test_keeper_subcommand_alias(env):
    aid, _ = _submit(env, f"request-record {UID} JIRA-1")
    assert env.store.get(aid).identifier == UID


# ----------------------------------------------------------------------
# UID flow
# ----------------------------------------------------------------------

def test_uid_request_approve_with_selections(env):
    aid, card = _submit(env, f"{UID} JIRA-123 run migration")
    assert f"approve|{aid}|" in card_values(card)
    assert "Prod DB" in card_text(card)
    # Requester got the "submitted" confirmation
    assert env.zoom.ephemerals_for(REQUESTER["userJid"])[0]["head"]["text"] == "Record Access Request Submitted"

    env.post(choose(f"perm|{aid}|can_edit"))
    env.post(choose(f"dur|{aid}|1h"))
    env.post(click(f"approve|{aid}|"))

    (grant,) = env.keeper.grants
    assert grant == dict(uid=UID, email="riley@example.com", permission=PermissionLevel.CAN_EDIT,
                         duration=3600, rotate=False)
    req = env.store.get(aid)
    assert req.status == RequestStatus.APPROVED
    assert "Approved" in card_text(env.zoom.last_card())
    (dm_to, dm) = env.zoom.dms[-1]
    assert dm_to == REQUESTER["userJid"]
    assert dm["head"]["text"] == "Record Access Granted" and f"#detail/{UID}" in card_text(dm)


def test_permanent_only_permission_ignores_duration(env):
    aid, _ = _submit(env, f"{UID} need ownership")
    env.post(choose(f"dur|{aid}|1h"))
    env.post(choose(f"perm|{aid}|change_owner"))
    env.post(click(f"approve|{aid}|"))
    assert env.keeper.grants[0]["permission"] == PermissionLevel.CHANGE_OWNER
    assert env.keeper.grants[0]["duration"] is None


def test_self_approval_blocked(env):
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|", user=REQUESTER))
    assert env.keeper.grants == []
    assert env.store.get(aid).status == RequestStatus.PENDING
    assert "cannot approve your own request" in card_text(env.zoom.ephemerals_for(REQUESTER["userJid"])[-1])


def test_requester_cannot_change_selections(env):
    aid, _ = _submit(env, f"{UID} need it")
    env.post(choose(f"perm|{aid}|change_owner", user=REQUESTER))
    assert env.store.get(aid).permission == PermissionLevel.VIEW_ONLY.value


def test_double_approve_only_grants_once(env):
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|"))
    env.post(click(f"approve|{aid}|"))
    assert len(env.keeper.grants) == 1
    assert "already processed" in card_text(env.zoom.ephemerals_for(APPROVER["userJid"])[-1])


def test_deny(env):
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"deny|{aid}|"))
    req = env.store.get(aid)
    assert req.status == RequestStatus.DENIED
    assert "Denied by Avery Approver" in card_text(env.zoom.last_card())
    assert "Denied" in card_text(env.zoom.dms[-1][1])
    assert env.keeper.grants == []


def test_invalid_select_value_ignored(env):
    aid, _ = _submit(env, f"{UID} need it")
    env.post(choose(f"perm|{aid}|owner"))  # NSF-only role on a Classic record
    assert env.store.get(aid).permission == PermissionLevel.VIEW_ONLY.value


# ----------------------------------------------------------------------
# Error handling
# ----------------------------------------------------------------------

def test_pam_rotation_not_configured_keeps_request_open(env):
    env.keeper.grant_result = {"success": False, "error_code": "pam_rotation_not_configured", "error": "x"}
    aid, card = _submit(env, f"{PAM_UID} rotate test")
    assert f"rot|{aid}|yes" in card_values(card)
    assert f"dur|{aid}|permanent" not in card_values(card)

    env.post(click(f"approve|{aid}|"))
    assert env.keeper.grants[0]["rotate"] is True
    req = env.store.get(aid)
    assert req.status == RequestStatus.PENDING and "Rotation is not configured" in req.banner

    env.keeper.grant_result = {"success": True, "expires_at": "soon"}
    env.post(choose(f"rot|{aid}|no"))
    env.post(click(f"approve|{aid}|"))
    assert env.keeper.grants[1]["rotate"] is False
    assert env.store.get(aid).status == RequestStatus.APPROVED


def test_owner_error_closes_card(env):
    env.keeper.grant_result = {"success": False, "error": "Cannot grant access to record owner (x)."}
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|"))
    assert env.store.get(aid).status == RequestStatus.OWNER
    assert "Owner" in card_text(env.zoom.last_card())


def test_permission_conflict_keeps_request_open(env):
    env.keeper.grant_result = {"success": False,
                               "error": "This user already has existing permissions. First revoke the user's existing access"}
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|"))
    assert env.store.get(aid).status == RequestStatus.PENDING


def test_invitation_sent(env):
    env.keeper.grant_result = {"success": True, "invitation_sent": True, "expires_at": "Pending Invitation"}
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|"))
    assert env.store.get(aid).status == RequestStatus.INVITATION_SENT
    assert "Share Invitation Sent" in card_text(env.zoom.dms[-1][1])


def test_unresolvable_requester_email(env):
    env.zoom.emails.pop("req-1")
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|"))
    assert env.keeper.grants == []
    assert "email" in env.store.get(aid).banner


# ----------------------------------------------------------------------
# Description (search) flow
# ----------------------------------------------------------------------

def test_description_search_select_approve_nsf(env):
    aid, card = _submit(env, '"nsf" need the secret')
    values = card_values(card)
    assert f"search|{aid}|" in values and f"approve|{aid}|" not in values

    # Approve isn't possible before a record is chosen
    env.post(click(f"approve|{aid}|"))
    assert env.keeper.grants == env.keeper.nsf_grants == []

    env.post(click(f"search|{aid}|"))
    card = env.zoom.last_card()
    assert f"rec|{aid}|0" in card_values(card)

    env.post(choose(f"rec|{aid}|0"))
    card = env.zoom.last_card()
    assert f"perm|{aid}|full-manager" in card_values(card)  # NSF roles offered

    env.post(choose(f"perm|{aid}|content-manager"))
    env.post(choose(f"dur|{aid}|24h"))
    env.post(click(f"approve|{aid}|"))

    (grant,) = env.keeper.nsf_grants
    assert grant == dict(uid=NSF_UID, email="riley@example.com",
                         role=NSFPermissionRole.CONTENT_MANAGER, duration=86400)
    assert env.store.get(aid).status == RequestStatus.APPROVED


def test_description_search_form_submit_and_change_record(env):
    aid, _ = _submit(env, '"nsf" need the secret')
    env.post(click(f"search|{aid}|"))
    card = env.zoom.last_card()
    assert card["settings"] == {"form": True}
    assert f"rec|{aid}|0" in card_values(card) and f"approve|{aid}|" not in card_values(card)

    # Submit without choosing: nothing selected, approver is told to pick one
    env.post(submit(None, f"pick|{aid}|"))
    assert env.store.get(aid).selected_item is None
    assert "Select an item in the dropdown first" in card_text(env.zoom.last_card())  # on the card, not a DM

    env.post(submit(f"rec|{aid}|0", f"pick|{aid}|"))
    card = env.zoom.last_card()
    assert env.store.get(aid).selected_item.uid == NSF_UID
    assert "settings" not in card
    assert {f"approve|{aid}|", f"change|{aid}|"} <= set(card_values(card))

    env.post(click(f"change|{aid}|"))
    assert env.store.get(aid).selected_item is None
    assert f"rec|{aid}|0" in card_values(env.zoom.last_card())


def test_only_resync_vault_runs_sync_down(env):
    aid, _ = _submit(env, '"nsf" need the secret')
    assert f"resync|{aid}|" in card_values(env.zoom.sent[0][1])  # offered before the first search

    edits_before = len(env.zoom.edits)
    env.post(click(f"search|{aid}|"))
    assert env.keeper.syncs == 0
    assert len(env.zoom.edits) == edits_before + 1  # results only: no "Searching..." edit to race with
    card = env.zoom.last_card()
    assert f"rec|{aid}|0" in card_values(card) and f"resync|{aid}|" in card_values(card)

    env.post(click(f"resync|{aid}|"))
    assert env.keeper.syncs == 1 and "Syncing the vault" in card_text(env.zoom.edits[-2][1])
    assert f"rec|{aid}|0" in card_values(env.zoom.last_card())

def test_form_submit_blocks_self_approval_by_jid(env):
    aid, _ = _submit(env, '"nsf" need the secret')
    env.post(click(f"search|{aid}|"))
    env.post(submit(f"rec|{aid}|0", f"pick|{aid}|", user={**REQUESTER, "userId": ""}))
    assert env.store.get(aid).selected_item is None


def test_description_search_no_results(env):
    aid, _ = _submit(env, '"does not exist" need it')
    env.post(click(f"search|{aid}|"))
    assert "No records found" in card_text(env.zoom.last_card())


def test_requester_cannot_search_own_request(env):
    aid, _ = _submit(env, '"prod" need it')
    env.post(click(f"search|{aid}|", user=REQUESTER))
    assert env.store.get(aid).searched is False


def test_state_survives_restart(env):
    from src.approval_store import ApprovalStore
    aid, _ = _submit(env, f"{UID} need it")
    env.post(choose(f"dur|{aid}|7d"))
    reloaded = ApprovalStore(env.app.config.data_dir)
    assert reloaded.get(aid).duration == "7d"


def test_setup_mode_reports_channel_jid(env):
    env.app.config._data["zoom"]["approvals_channel_jid"] = "xxxxxxxx@conference.xmpp.zoom.us"
    env.post(slash(f"{UID} need it"))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert CHANNEL in card_text(msg) and "not configured" in card_text(msg)
    # Only the private reply was sent: no approval card was posted to a channel
    assert all(vis for _, _, vis in env.zoom.sent)
    assert env.store._items == {}


def test_self_approval_allowed_when_configured(env):
    env.app.config._data["approvals"] = {"allow_self_approval": True}
    aid, _ = _submit(env, f"{UID} need it")
    env.post(click(f"approve|{aid}|", user=REQUESTER))
    assert len(env.keeper.grants) == 1
    assert env.store.get(aid).status == RequestStatus.APPROVED


def _search_submit(aid, query, user=APPROVER):
    items = [{"actionItem": {"text": "Search", "value": f"search|{aid}|"}},
             {"plain_text_input": {"action_id": "search_query", "value": query}}]
    return {"event": "chat_message.submit",
            "payload": {"account_id": "acct-1", "operator_id": user["userId"],
                        "object": {"to_jid": CHANNEL, "user_jid": user["userJid"], "submit_items": items}}}


def test_results_are_a_dropdown_with_editable_search(env):
    aid, _ = _submit(env, '"prod" need it')
    env.post(click(f"search|{aid}|"))
    card = env.zoom.last_card()
    items = [i for s in card["body"] for i in s.get("sections", [])]
    assert not any(i["type"] == "radio_buttons" for i in items)
    search_box = next(i for i in items if i.get("action_id") == "search_query")
    assert search_box["value"] == "prod"
    assert next(i for i in items if i["type"] == "select")["select_items"][0]["value"] == f"rec|{aid}|0"

    # Approver changes the search text; the requester's description is kept on the request
    env.post(_search_submit(aid, "nsf"))
    request = env.store.get(aid)
    assert request.search_query == "nsf" and request.identifier == "prod"
    assert request.search_results[0]["uid"] == NSF_UID
    assert '"value": "nsf"' in card_text(env.zoom.last_card())

    env.post(_search_submit(aid, "   "))
    assert "Enter something to search for" in card_text(env.zoom.last_card())


def test_dropdown_capped_at_20_with_real_total(env):
    from src.models import KeeperRecord
    for i in range(157):
        uid = f"R{i:021d}"
        env.keeper.records[uid] = KeeperRecord(uid=uid, title=f"Bulk {i}", record_type="login")
    aid, _ = _submit(env, '"bulk" need it')
    env.post(click(f"search|{aid}|"))
    card = env.zoom.last_card()
    select = next(i for s in card["body"] for i in s.get("sections", []) if i["type"] == "select")
    assert len(select["select_items"]) == 20
    note = next(i for s in card["body"] for i in s.get("sections", []) if i["type"] == "alert")
    assert (note["level"], note["text"]) == (
        "INFO", '157 record(s) match "bulk"; showing the first 20. Change the search to narrow it down.')


# ----------------------------------------------------------------------
# Commander Service Mode down (e.g. its container is stopped)
# ----------------------------------------------------------------------

def test_commander_down_reports_error_for_request(env):
    env.keeper.reachable = False
    env.post(slash(f"request-record {UID} need it"))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert msg["head"]["text"] == "Record Access Request"
    assert (msg["body"][0]["level"], msg["body"][0]["text"]) == ("ERROR", "Keeper service unavailable")
    assert [to for to, _, _ in env.zoom.sent] == [REQUESTER["userJid"]]  # no approval card


def test_commander_down_reports_error_before_opening_form(env):
    env.keeper.reachable = False
    env.post(slash("request-folder"))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert "Keeper service unavailable" in card_text(msg) and "settings" not in msg


def test_commander_down_reports_error_for_create_secret(env):
    env.keeper.reachable = False
    env.post(slash("create-secret"))
    (msg,) = env.zoom.ephemerals_for(REQUESTER["userJid"])
    assert msg["head"]["text"] == "Create Secret" and "Keeper service unavailable" in card_text(msg)


def test_commander_down_shown_on_request_form(env):
    env.keeper.reachable = False
    env.post(_form_submit("rqsubmit||record", UID, "need it"))
    card = env.zoom.last_card()
    assert card["settings"] == {"form": True} and "Keeper service unavailable" in card_text(card)
    assert _form_inputs(card) == {"rq_identifier": UID, "rq_justification": "need it"}
    assert env.zoom.sent == []


def test_help_works_while_commander_down(env):
    env.keeper.reachable = False
    env.post(slash("help"))
    assert "request-record" in card_text(env.zoom.ephemerals_for(REQUESTER["userJid"])[-1])
