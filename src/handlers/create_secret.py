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

"""
``/keeper create-secret``: create a record in one of the requester's shared
folders, using two form cards in the user's 1:1 chat with the bot. The chosen folder travels in the card's button values, so
no state is stored. Submitted field values (which may include a password) are
never logged, stored, or echoed back.

Only folders the user can add records to are offered, and because card values come from the client,
the folder (and subfolder) are checked again against Commander before each step that uses them.
"""

from typing import Any, Dict, List

from ..logger import logger
from ..utils import (
    URL_SCHEME_WARNING, clean_field, is_safe_web_url, policy_message, resolve_approval_channel, sanitize_hyperlinks,
)
from ..views import (
    CREATE_SECRET_TITLE, CS_BACK, CS_CANCEL, CS_CREATE, CS_FIND, CS_FOLDER, CS_FOLDER_FIND, CS_FOLDER_SYNC,
    CS_NEXT, CS_SUB_SYNC, CS_SUBFOLDER, GENERATE_PASSWORD,
    NOTE_ERROR, NOTE_WARN,
    build_create_secret_folder_card, build_create_secret_form, build_create_secret_notification,
    build_create_secret_result, build_create_secret_status, decode_folder, notice_content, safe_path,
)
from .forms import password_choice, password_mode, submitted_values

CREATE_SECRET_ACTIONS = (CS_FOLDER_FIND, CS_FOLDER_SYNC, CS_NEXT, CS_FIND, CS_SUB_SYNC, CS_CREATE, CS_BACK,
                         CS_CANCEL)


def _edit(zoom_client, message_id: str, user_jid: str, account_id: str, content: Dict[str, Any]):
    try:
        zoom_client.edit_message(message_id=message_id, to_jid=user_jid, content=content,
                                 user_jid=user_jid, account_id=account_id)
    except Exception as e:
        logger.error(f"Failed to update create-secret card: {e}")


def _reply(zoom_client, user_jid: str, account_id: str, text: str, level: str = NOTE_WARN):
    zoom_client.send_ephemeral(user_jid=user_jid, content=notice_content(text, level, CREATE_SECRET_TITLE),
                               account_id=account_id)


NO_WRITE_ACCESS = "You don't have permission to add records to that folder. Select another."


def _writable_parent(keeper_client, email: str, folder_uid: str):
    """
    ``(folder, writable_uids, folders, error)``: ``folder`` is the shared folder from Commander's
    data when the user can add records to it, else ``None``.
    """
    folders, writable_uids, error = keeper_client.get_user_share_info(email)
    folder = next((f for f in folders if f["uid"] == folder_uid), None)
    return folder, writable_uids, folders, error


def _selectable_subfolders(keeper_client, folder: Dict[str, Any], writable_uids) -> List[Dict[str, Any]]:
    """Subfolders offered in step 2: a Nested Share subfolder needs write access of its own."""
    subfolders = keeper_client.list_subfolders(folder["uid"])
    if folder["is_nsf"]:
        return [sf for sf in subfolders if sf["uid"] in writable_uids]
    return subfolders


def _can_create_in(target: Dict[str, Any], folder: Dict[str, Any], writable_uids) -> bool:
    """A subfolder target from Commander's data: inside the chosen shared folder, and writable."""
    if not target:
        return False
    if folder["is_nsf"]:
        return target["is_nsf"] and target["uid"] in writable_uids
    return not target["is_nsf"] and target["shared_folder_uid"] == folder["uid"]


def _no_access(zoom_client, keeper_client, message_id, user_jid, account_id, folders, error, folder_uid, email):
    """Back to step 1 with a warning: the chosen folder isn't one the user can add records to."""
    logger.warning(f"Create-secret: rejected folder {folder_uid} for {email}: no write access")
    if error:
        content = build_create_secret_status(f"Could not load shared folders: {error.get('error')}", NOTE_ERROR)
    else:
        content = build_create_secret_folder_card(folders, notice=NO_WRITE_ACCESS)
    _edit(zoom_client, message_id, user_jid, account_id, content)


def handle_create_secret_command(payload: Dict[str, Any], zoom_client, config, keeper_client, store):
    """Post the folder picker, listing only shared folders shared with the requester."""
    user_id = payload.get("userId", "")
    user_jid = payload.get("userJid", "")
    account_id = payload.get("accountId", "")

    email = zoom_client.get_user_email(user_id, hint=payload.get("userEmail") or payload.get("email"))
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to find your shared folders.", NOTE_ERROR)
        return

    # Load first, then post one card: no "Loading..." message to replace a second later
    logger.info(f"User {user_id} ({email}) requesting create-secret")
    folders, error = keeper_client.get_user_shared_folders(email)
    if error:
        content = build_create_secret_status(f"Could not load shared folders: {error.get('error')}", NOTE_ERROR)
    elif not folders:
        content = build_create_secret_status(
            "No shared folders found for your account.\n\n"
            "Please ensure you have been granted access to at least one shared folder by your administrator."
        )
    else:
        content = build_create_secret_folder_card(folders)
    try:
        zoom_client.send_message(to_jid=user_jid, content=content, user_jid=user_jid, account_id=account_id)
    except Exception as e:
        logger.error(f"Failed to open create-secret card: {e}")


def cancel_create_secret(payload: Dict[str, Any], zoom_client):
    """Cancel button (``interactive_message_actions``) on either create-secret card."""
    _edit(zoom_client, payload.get("messageId", ""), payload.get("userJid", ""), payload.get("accountId", ""),
          build_create_secret_status("Create secret cancelled."))


def back_to_folders(payload: Dict[str, Any], zoom_client, keeper_client):
    """Back button (``interactive_message_actions``) on step 2: show the shared folder step again."""
    message_id, user_jid = payload.get("messageId", ""), payload.get("userJid", "")
    account_id = payload.get("accountId", "")
    email = zoom_client.get_user_email(payload.get("userId", ""), hint=payload.get("userEmail"))
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to find your shared folders.", NOTE_ERROR)
        return
    folders, error = keeper_client.get_user_shared_folders(email)
    if error:
        content = build_create_secret_status(f"Could not load shared folders: {error.get('error')}", NOTE_ERROR)
    else:
        content = build_create_secret_folder_card(folders)
    _edit(zoom_client, message_id, user_jid, account_id, content)


def handle_create_secret_submit(button_value: str, items: List[Dict[str, Any]], payload: Dict[str, Any],
                                zoom_client, config, keeper_client):
    """``chat_message.submit`` from either create-secret form card."""
    obj = payload.get("object") or {}
    user_jid = obj.get("user_jid", "")
    message_id = obj.get("bot_msg_id", "")
    account_id = payload.get("account_id", "")
    inputs = submitted_values(items, (CS_FOLDER, CS_SUBFOLDER, GENERATE_PASSWORD))
    action = button_value.split("|", 1)[0]

    if action in (CS_FOLDER_FIND, CS_FOLDER_SYNC):
        _find_shared_folder(inputs, payload, user_jid, message_id, account_id, zoom_client, keeper_client,
                            resync=action == CS_FOLDER_SYNC)
    elif action == CS_NEXT:
        _folder_chosen(inputs, payload, user_jid, message_id, account_id, zoom_client, keeper_client)
    elif action in (CS_FIND, CS_SUB_SYNC):
        _find_subfolder(button_value, inputs, payload, user_jid, message_id, account_id, zoom_client,
                        keeper_client, resync=action == CS_SUB_SYNC)
    elif action == CS_CREATE:
        _create_record(button_value, inputs, payload, user_jid, message_id, account_id,
                       zoom_client, config, keeper_client)


def _sync_vault(keeper_client, zoom_client, user_jid: str, account_id: str) -> bool:
    """Re-Sync Vault: run ``sync-down``. False when Commander rejected it (the reason is sent to the user)."""
    ok, sync_error = keeper_client.sync_down()
    if sync_error:
        _reply(zoom_client, user_jid, account_id,
               f"Vault sync failed: {sync_error.get('error', 'Commander rejected sync-down')}", NOTE_ERROR)
        return False
    if not ok:
        _reply(zoom_client, user_jid, account_id,
               "Vault sync did not complete; showing folders from the last sync.", NOTE_WARN)
    return True


def _find_shared_folder(inputs, payload, user_jid, message_id, account_id, zoom_client, keeper_client,
                        resync: bool = False):
    """Step 1 "Search" / "Re-Sync Vault": reload the user's shared folders and show the matching ones."""
    find = inputs.get("cs_folder_find", "").strip()
    email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to find your shared folders.", NOTE_ERROR)
        return
    if resync:  # progress card only for the slow sync (see search.handle_search_records)
        _edit(zoom_client, message_id, user_jid, account_id,
              build_create_secret_status("Syncing the vault and loading your shared folders..."))
        _sync_vault(keeper_client, zoom_client, user_jid, account_id)  # on failure, still show the cached folders
    folders, error = keeper_client.get_user_shared_folders(email)
    if error:
        content = build_create_secret_status(f"Could not load shared folders: {error.get('error')}", NOTE_ERROR)
    else:
        content = build_create_secret_folder_card(folders, find=find)
    _edit(zoom_client, message_id, user_jid, account_id, content)


def _folder_chosen(inputs, payload, user_jid, message_id, account_id, zoom_client, keeper_client):
    if CS_FOLDER not in inputs:
        # Redraw step 1 with the warning on the card (and the user's search kept)
        email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
        folders, error = keeper_client.get_user_shared_folders(email) if email else ([], None)
        if email and not error:
            _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_folder_card(
                folders, find=inputs.get("cs_folder_find", ""), notice="Select a shared folder in the dropdown first."))
        else:
            _reply(zoom_client, user_jid, account_id, "Select a shared folder in the dropdown first.")
        return
    folder_uid = decode_folder(inputs[CS_FOLDER])[1]
    email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to find your shared folders.", NOTE_ERROR)
        return
    folder, writable_uids, folders, error = _writable_parent(keeper_client, email, folder_uid)
    if not folder:
        _no_access(zoom_client, keeper_client, message_id, user_jid, account_id, folders, error, folder_uid, email)
        return
    logger.info(f"Create-secret: user {user_jid} selected shared folder {folder_uid} (is_nsf={folder['is_nsf']})")
    _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_form(
        folder_uid, folder["name"], folder["is_nsf"], _selectable_subfolders(keeper_client, folder, writable_uids)))


def _find_subfolder(button_value, inputs, payload, user_jid, message_id, account_id, zoom_client, keeper_client,
                    resync: bool = False):
    """"Find" / "Re-Sync Vault" on step 2: redraw with the matching subfolders, keeping typed fields."""
    folder_uid = decode_folder(button_value)[1]
    find = inputs.get("cs_find", "").strip()
    prefill = {key: inputs.get(f"cs_{key}", "") for key in ("title", "login", "url", "notes")}
    email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to find your shared folders.", NOTE_ERROR)
        return
    if resync:
        _edit(zoom_client, message_id, user_jid, account_id,
              build_create_secret_status("Syncing the vault and loading the folder..."))
        _sync_vault(keeper_client, zoom_client, user_jid, account_id)
    folder, writable_uids, folders, error = _writable_parent(keeper_client, email, folder_uid)
    if not folder:
        _no_access(zoom_client, keeper_client, message_id, user_jid, account_id, folders, error, folder_uid, email)
        return
    subfolders = _selectable_subfolders(keeper_client, folder, writable_uids)
    logger.debug(f"Create-secret: subfolder search in {folder_uid} ({len(subfolders)} subfolder(s))")
    _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_form(
        folder_uid, folder["name"], folder["is_nsf"], subfolders, find=find, prefill=prefill))


def _create_record(button_value, inputs, payload, user_jid, message_id, account_id,
                   zoom_client, config, keeper_client):
    folder_uid = decode_folder(button_value)[1]
    title = clean_field(inputs.get("cs_title", ""))
    login = clean_field(inputs.get("cs_login", ""))
    password = inputs.get("cs_password", "").strip()
    url = clean_field(inputs.get("cs_url", ""))
    notes = inputs.get("cs_notes", "").strip()

    email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
    if not email:
        _reply(zoom_client, user_jid, account_id,
               "Could not look up your Zoom email, which is needed to check the folder.", NOTE_ERROR)
        return
    folder, writable_uids, folders, error = _writable_parent(keeper_client, email, folder_uid)
    if not folder:
        _no_access(zoom_client, keeper_client, message_id, user_jid, account_id, folders, error, folder_uid, email)
        return
    folder_name, parent_is_nsf = folder["name"], folder["is_nsf"]
    selected_uid = decode_folder(inputs[CS_SUBFOLDER])[1] if CS_SUBFOLDER in inputs else None

    def redraw(notice: str):
        """The form again with a warning, keeping what was typed (never the password) and the subfolder."""
        _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_form(
            folder_uid, folder_name, parent_is_nsf, _selectable_subfolders(keeper_client, folder, writable_uids),
            find=inputs.get("cs_find", ""), prefill={"title": title, "login": login, "url": url, "notes": notes},
            notice=notice, selected_uid=selected_uid))

    if not title:
        redraw("Title is required. Fill it in and click Create Record again.")
        return
    if not is_safe_web_url(url):
        redraw(URL_SCHEME_WARNING)
        return
    password, generate_password, password_error = password_choice(password, bool(inputs.get(GENERATE_PASSWORD)))
    if password_error:
        redraw(password_error)
        return

    target_uid, target_is_nsf = folder_uid, parent_is_nsf
    folder_path = folder_name
    if selected_uid and selected_uid != folder_uid:
        # Checked against Commander's data for that UID, never the card's values
        target = keeper_client.get_folder_info(selected_uid)
        if not _can_create_in(target, folder, writable_uids):
            logger.warning(f"Create-secret: rejected subfolder {selected_uid} of {folder_uid} for {email}")
            redraw("You don't have permission to add records to that subfolder. Select another.")
            return
        # A subfolder has its shared folder's type: Commander keeps Classic folders out of
        # Nested Share Folders and vice versa, so NSF parent => nsf-record-add
        target_uid = target["uid"]
        tree_path = next((sf["path"] for sf in keeper_client.list_subfolders(folder_uid)
                          if sf["uid"] == target_uid), target["name"])
        folder_path = f"{folder_name} / {tree_path}"

    _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_status(
        f"*Creating your secret...*\n\n*Title:* {sanitize_hyperlinks(title)}\n"
        f"*Folder:* {safe_path(folder_path)}\n\n"
        f"Please wait, this may take a few seconds."
    ))
    logger.info(f"Create-secret: user {user_jid} creating record '{title}' in folder {target_uid} "
                f"(is_nsf={target_is_nsf}, password: {password_mode(password, generate_password)})")

    result = keeper_client.create_record(
        title=title, folder_uid=target_uid, is_nsf=target_is_nsf,
        login=login or None, password=password,
        url=url or None, notes=notes or None, generate_password=generate_password,
    )

    if not result.get("success"):
        error = " ".join(str(result.get("error", "Unknown error")).split())
        logger.error(f"Create-secret failed for '{title}' in {target_uid}: {error}")
        if result.get("policy"):
            # Role policy (record type, password rules): the form again with the reason, password cleared
            redraw(policy_message(result))
            return
        _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_result(title, "", folder_path, error))
        return

    record_uid = result.get("record_uid", "Unknown")
    _edit(zoom_client, message_id, user_jid, account_id, build_create_secret_result(title, record_uid, folder_path))
    logger.info(f"Record '{title}' ({record_uid}) created by {user_jid} in {folder_path}")

    obj = payload.get("object") or {}
    email = zoom_client.get_user_email(payload.get("operator_id", ""), hint=None)
    # Approvers know users by their Keeper (email) identity, not the Zoom JID
    requester = email or obj.get("user_name") or user_jid
    channel = resolve_approval_channel(config, keeper_client, email)
    try:
        zoom_client.send_message(
            to_jid=channel, content=build_create_secret_notification(requester, record_uid, title, folder_path),
            user_jid=user_jid, account_id=account_id,
        )
    except Exception as e:
        logger.error(f"Failed to post create-secret notification: {e}")
