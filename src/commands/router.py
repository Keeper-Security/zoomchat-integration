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
Routes ``/keeper <sub-command> ...`` (one Zoom slash command per app) to its
handler. The slash command name itself is not in the payload, so a dev app
with a different command name (e.g. ``/keeperdemo``) works the same way.
"""

from typing import Any, Dict

from ..logger import logger
from ..models import RequestType
from ..utils import is_channel_jid
from ..views import (
    CREATE_SECRET_TITLE, NOTE_INFO, NOTE_WARN, REQUEST_FORM_TITLES,
    build_service_unavailable_content, build_usage_content, notice_content,
)
from ..handlers.create_secret import handle_create_secret_command
from .request_access import handle_access_request

ACCESS_SUBCOMMANDS = {
    "request-record": RequestType.RECORD,
    "request_record": RequestType.RECORD,
    "request-folder": RequestType.FOLDER,
    "request_folder": RequestType.FOLDER,
    "one-time-share": RequestType.ONE_TIME_SHARE,
    "one_time_share": RequestType.ONE_TIME_SHARE,
}
HELP_SUBCOMMANDS = ("", "help", "-h", "--help")
CREATE_SECRET_SUBCOMMANDS = ("create-secret", "create_secret")
PLANNED_SUBCOMMANDS = ("request-pamworkflow",)


def handle_command(payload: Dict[str, Any], zoom_client, config, keeper_client, store):
    """Handle a ``bot_notification`` (slash command or message in the bot's 1:1 chat)."""
    user_jid = payload.get("userJid", "")
    account_id = payload.get("accountId", "")
    reply_to = payload.get("toJid") or user_jid
    parts = (payload.get("cmd") or "").strip().split(None, 1)
    subcommand = parts[0].lower().lstrip("/") if parts else ""
    text = parts[1] if len(parts) > 1 else ""

    def respond(content):
        zoom_client.send_ephemeral(user_jid=user_jid, content=content, account_id=account_id)

    # First-time setup: no approvals channel yet, so report this chat's JID
    if not config.zoom.approvals_channel_jid:
        logger.warning(f"Approvals channel not configured; this chat's JID is {reply_to}")
        if is_channel_jid(reply_to):
            hint = (f"This channel's JID is:\n`{reply_to}`\n\n"
                    f"If this is the approvals channel, set `zoom.approvals_channel_jid` to it "
                    f"in zoom_config.yaml and restart the app.")
        else:
            hint = ("Run this command inside the approvals channel (with the app added to it) "
                    "to see that channel's JID.")
        respond(notice_content(f"*Keeper app setup: approvals channel not configured*\n\n{hint}", NOTE_WARN))
        return

    # Commands that need Commander: say so at once when its service is down, instead of
    # a misleading "not found" or a request card that can never be approved
    needs_commander = {**{name: REQUEST_FORM_TITLES[t] for name, t in ACCESS_SUBCOMMANDS.items()},
                       **{name: CREATE_SECRET_TITLE for name in CREATE_SECRET_SUBCOMMANDS}}
    if subcommand in needs_commander and not keeper_client.is_reachable():
        logger.warning(f"Rejected /{subcommand} from {payload.get('userName') or user_jid}: "
                       f"Keeper Commander Service Mode is not reachable")
        respond(build_service_unavailable_content(needs_commander[subcommand]))
        return

    if subcommand in ACCESS_SUBCOMMANDS:
        handle_access_request(payload, text, ACCESS_SUBCOMMANDS[subcommand],
                              zoom_client, config, keeper_client, store)
    elif subcommand in CREATE_SECRET_SUBCOMMANDS:
        handle_create_secret_command(payload, zoom_client, config, keeper_client, store)
    elif subcommand in HELP_SUBCOMMANDS:
        respond(build_usage_content())
    elif subcommand in PLANNED_SUBCOMMANDS:
        respond(build_usage_content(f"{subcommand} is not available yet.", NOTE_INFO))
    else:
        respond(build_usage_content(f"Unknown command: {subcommand}"))
