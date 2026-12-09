# -*- coding: utf-8 -*-
#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2026 Keeper Security Inc.
# Contact: commander@keepersecurity.com
#

"""Handlers for ``/keeper request-record``, ``request-folder`` and ``one-time-share``."""

from typing import Any, Callable, Dict, List

from ..keeper_client import KeeperClient
from ..models import AccessRequest, RequestType
from ..utils import (
    is_pam_record_type,
    generate_approval_id, is_valid_uid, parse_command_text,
    sanitize_user_input, MAX_JUSTIFICATION_LENGTH, MAX_IDENTIFIER_LENGTH,
    resolve_approval_channel, format_timestamp,
)
from ..views import (
    build_request_form, build_request_submitted_content, build_service_unavailable_content, decode_value, post_approval_request, text_content,
    APP_NAME, NOTE_WARN, REQUEST_FORM_TITLES, RQ_IDENTIFIER, RQ_JUSTIFICATION, notice_content, select_item,
)
from ..handlers.forms import submitted_values
from ..logger import logger


def _lookup_record(identifier: str, keeper_client, respond: Callable):
    """Record for a UID request, or None after telling the requester why not."""
    record = keeper_client.get_record_by_uid(identifier)
    if not record:
        respond(notice_content(
            f"*Record Not Found*\n\nNo record found with UID: `{identifier}`\n\n"
            f"Please verify the UID and try again."
        ))
        return None
    if record.record_type in KeeperClient._FOLDER_ITEM_TYPES:
        logger.warning(f"UID {identifier} is a folder, not a record")
        respond(notice_content(
            f"*Invalid UID Type*\n\nThe UID `{identifier}` is a *folder*, not a record.\n\n"
            f"Use `/keeper request-folder {identifier} <justification>` instead."
        ))
        return None
    return record


def _lookup_one_time_share_record(identifier: str, keeper_client, respond: Callable):
    """Record for a one-time share: Classic, non-PAM records only."""
    record = _lookup_record(identifier, keeper_client, respond)
    if not record:
        return None
    if is_pam_record_type(record.record_type):
        logger.warning(f"One-time share requested for PAM record {identifier} ({record.record_type})")
        respond(notice_content(
            f"*PAM Record Not Supported*\n\nThe record `{identifier}` is a *PAM record*. "
            f"One-time share links cannot be created for PAM records.\n\n"
            f"Use `/keeper request-record {identifier} <justification>` to request access instead."
        ))
        return None
    if record.is_nsf:
        respond(notice_content(
            f"*Nested Share Folder Record Not Supported*\n\nThe record `{identifier}` is in a Nested "
            f"Share Folder. One-time share links can only be created for Classic records.\n\n"
            f"Use `/keeper request-record {identifier} <justification>` to request access instead."
        ))
        return None
    return record


def _lookup_folder(identifier: str, keeper_client, respond: Callable):
    """Folder for a UID request (with PAM detection), or None after telling the requester why not."""
    folder = keeper_client.get_folder_by_uid(identifier)
    if not folder:
        respond(notice_content(
            f"*Folder Not Found*\n\nNo folder found with UID: `{identifier}`\n\n"
            f"Please verify the UID and try again."
        ))
        return None
    if folder.folder_type == "record":
        logger.warning(f"UID {identifier} is a record, not a folder")
        respond(notice_content(
            f"*Invalid UID Type*\n\nThe UID `{identifier}` is a *record*, not a folder.\n\n"
            f"Use `/keeper request-record {identifier} <justification>` instead."
        ))
        return None
    if not folder.is_nsf:
        is_pam, pam_error = keeper_client.is_pam_user_folder(identifier)
        if pam_error:
            respond(notice_content(
                f"*Folder request could not be submitted.*\n\n{pam_error.get('error')}\n\n"
                f"*Folder UID:* `{identifier}`"
            ))
            return None
        folder.is_pam = is_pam
    return folder


LOOKUPS = {
    RequestType.RECORD: _lookup_record,
    RequestType.FOLDER: _lookup_folder,
    RequestType.ONE_TIME_SHARE: _lookup_one_time_share_record,
}


def _subcommand(request_type: RequestType) -> str:
    if request_type == RequestType.ONE_TIME_SHARE:
        return "one-time-share"
    return f"request-{'folder' if request_type == RequestType.FOLDER else 'record'}"


def _open_request_form(user_jid: str, account_id: str, request_type: RequestType, zoom_client,
                       identifier: str = "", justification: str = ""):
    """Ask for the missing UID / description or justification with a form in the user's 1:1 chat."""
    try:
        zoom_client.send_message(to_jid=user_jid, content=build_request_form(request_type, identifier, justification),
                                 user_jid=user_jid, account_id=account_id)
    except Exception as e:
        logger.error(f"Failed to open {_subcommand(request_type)} form: {e}")


def handle_access_request(payload: Dict[str, Any], text: str, request_type: RequestType,
                          zoom_client, config, keeper_client, store):
    """
    ``/keeper <sub-command> [record|folder] [reason]``: submit the request, or open the
    request form when the UID / description or the justification is missing.
    ``payload`` is Zoom's ``bot_notification`` payload; ``text`` is the command text
    after the sub-command.
    """
    user_jid = payload.get("userJid", "")
    account_id = payload.get("accountId", "")
    title = REQUEST_FORM_TITLES[request_type]

    def respond(content):
        # Replies about this request are titled after it instead of the generic app name
        if content.get("head", {}).get("text") == APP_NAME:
            content["head"]["text"] = title
        zoom_client.send_ephemeral(user_jid=user_jid, content=content, account_id=account_id)

    identifier, justification = parse_command_text(text)
    if not identifier or not justification:
        # The form submit event has no user name, so keep it from the command
        zoom_client.remember_user_name(payload.get("userId", ""), payload.get("userName"))
        logger.info(f"Opening {_subcommand(request_type)} form for {payload.get('userName') or user_jid}: "
                    f"{'justification' if identifier else 'UID or description'} missing")
        _open_request_form(user_jid, account_id, request_type, zoom_client, identifier, justification)
        return

    submit_access_request(payload, identifier, justification, request_type,
                          zoom_client, config, keeper_client, store, respond, respond)


def handle_request_form_submit(button_value: str, items: List[Dict[str, Any]], payload: Dict[str, Any],
                               zoom_client, config, keeper_client, store):
    """``chat_message.submit`` from the request form: submit, or redraw the form with the reason."""
    obj = payload.get("object") or {}
    user_jid = obj.get("user_jid", "")
    account_id = payload.get("account_id", "")
    message_id = obj.get("bot_msg_id", "")
    try:
        request_type = RequestType(decode_value(button_value)[2])
    except ValueError:
        logger.warning(f"Request form submit with unknown request type: {button_value!r}")
        return
    inputs = submitted_values(items)
    # Quotes around a description (as typed in the command) and markdown markers are dropped
    identifier = inputs.get(RQ_IDENTIFIER, "").strip().strip("\"'“”‘’*_~`").strip()
    justification = inputs.get(RQ_JUSTIFICATION, "").strip()

    def edit(content):
        try:
            zoom_client.edit_message(message_id=message_id, to_jid=user_jid, content=content,
                                     user_jid=user_jid, account_id=account_id)
        except Exception as e:
            logger.error(f"Failed to update {_subcommand(request_type)} form: {e}")

    def redraw(content):
        """The form again with the error reply's text, keeping what the user typed."""
        edit(build_request_form(request_type, identifier, justification, notice=content.get("body")))

    noun = "folder" if request_type == RequestType.FOLDER else "record"
    missing = [label for label, value in ((f"{noun.capitalize()} UID or description", identifier),
                                          ("Justification", justification)) if not value]
    if missing:
        edit(build_request_form(request_type, identifier, justification,
                                notice=f"{' and '.join(missing)} required. Fill in and click Submit Request again."))
        return

    if not keeper_client.is_reachable():
        redraw(build_service_unavailable_content())
        return

    user_id = payload.get("operator_id", "")
    request_payload = {
        "userId": user_id,
        "userJid": user_jid,
        "userName": zoom_client.get_user_name(user_id, hint=obj.get("user_name")) or user_jid,
        "accountId": account_id,
    }
    submit_access_request(request_payload, identifier, justification, request_type,
                          zoom_client, config, keeper_client, store, redraw, edit)


def cancel_request_form(payload: Dict[str, Any], zoom_client):
    """Cancel button (``interactive_message_actions``) on the request form."""
    value = (payload.get("actionItem") or {}).get("value", "")
    try:
        title = REQUEST_FORM_TITLES[RequestType(decode_value(value)[2])]
    except ValueError:
        title = APP_NAME
    user_jid = payload.get("userJid", "")
    try:
        zoom_client.edit_message(message_id=payload.get("messageId", ""), to_jid=user_jid,
                                 content=text_content("Request cancelled.", title=title),
                                 user_jid=user_jid, account_id=payload.get("accountId", ""))
    except Exception as e:
        logger.error(f"Failed to close request form: {e}")


def submit_access_request(payload: Dict[str, Any], identifier: str, justification: str,
                          request_type: RequestType, zoom_client, config, keeper_client, store,
                          respond: Callable, on_submitted: Callable):
    """
    Validate the UID / description and justification, look up a UID, and post the
    approval card. ``respond`` gets an error reply; ``on_submitted`` the confirmation.
    """
    user_id = payload.get("userId", "")
    user_jid = payload.get("userJid", "")
    user_name = payload.get("userName") or user_id
    account_id = payload.get("accountId", "")
    noun = "folder" if request_type == RequestType.FOLDER else "record"
    lookup = LOOKUPS[request_type]

    identifier, id_valid, id_error = sanitize_user_input(identifier, MAX_IDENTIFIER_LENGTH)
    if not id_valid:
        respond(notice_content(f"*Invalid Input*\n\n{id_error}"))
        return

    justification, just_valid, just_error = sanitize_user_input(justification, MAX_JUSTIFICATION_LENGTH)
    if not just_valid:
        respond(notice_content(f"*Invalid Input*\n\n{just_error}"))
        return

    if not identifier or not justification:
        respond(notice_content(
            f"{noun.capitalize()} and justification can't be empty after removing special characters.",
            NOTE_WARN,
        ))
        return

    is_uid = is_valid_uid(identifier)
    item = None
    if is_uid:
        logger.info(f"Fetching {noun} details for UID: {identifier}")
        item = lookup(identifier, keeper_client, respond)
        if not item:
            return

    approval_id = generate_approval_id()

    # Multi-channel approver: route to the requester's team channel when
    # enabled, else the default approvals channel.
    # Shown on the card and used for team-channel routing; looked up again at approval if this fails
    requester_email = zoom_client.get_user_email(user_id, hint=payload.get("userEmail") or payload.get("email"))
    approvals_channel = resolve_approval_channel(config, keeper_client, requester_email)

    request = AccessRequest(
        approval_id=approval_id,
        requester_id=user_id,
        requester_jid=user_jid,
        requester_name=user_name,
        requester_email=requester_email,
        identifier=identifier,
        is_uid=is_uid,
        justification=justification,
        created_at=format_timestamp(),
        account_id=account_id,
        request_type=request_type.value,
        channel_jid=approvals_channel,
        duration="5m",
    )
    if item:
        select_item(request, item)

    try:
        request.message_id = post_approval_request(zoom_client, request)
        store.save(request)
        logger.info(
            f"Submitted [approval_id={approval_id}]: {request_type.value.replace('_', ' ')} request for "
            f"{'UID' if is_uid else 'description'} '{identifier}' by {user_name} ({user_id}) "
            f"-> {approvals_channel}"
        )
        on_submitted(build_request_submitted_content(request))
    except Exception as e:
        logger.error(f"Error posting approval request: {e}")
        respond(notice_content(
            f"*Failed to submit access request*\n\n"
            f"Please try again or contact support.\n\nError: {str(e)}"
        ))
