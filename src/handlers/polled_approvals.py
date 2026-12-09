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
Approve / Deny on cards the pollers post (PEDM requests, Cloud SSO devices).

There is no self-approval check: the requester is an endpoint account or a Keeper user
signing in on a new device, not the Zoom user clicking, and nobody is sent a DM.
"""

from typing import Any, Callable, Dict

from ..logger import logger
from ..models import CardStatus
from ..utils import format_timestamp
from ..views import NOTE_INFO, NOTE_WARN, decode_value
from .approvals import InteractionContext


def clicked_action(payload: Dict[str, Any]):
    """``(action, key)`` of the clicked button."""
    action, key, _ = decode_value((payload.get("actionItem") or {}).get("value", ""))
    return action, key


def run_card_action(payload: Dict[str, Any], zoom_client, config, store, *, approve: bool, label: str,
                    act: Callable[[str], Dict[str, Any]], update_card: Callable) -> None:
    """
    Run ``act(key)`` (Commander approve or deny) for the clicked card and show the outcome on it.
    ``label`` names the request in replies and logs ("PEDM request", "device approval request").
    """
    _, key = clicked_action(payload)
    verb = "approve" if approve else "deny"
    ctx = InteractionContext(payload, config)
    logger.info(f"{label} {verb} clicked by {ctx.user_name} ({ctx.user_id}) for {key}")

    # The lock makes a second click wait, then see the first click's outcome
    with store.locked(key) as request:
        if request is None:
            ctx.reply(zoom_client, f"This {label} is no longer available.", NOTE_WARN)
            return
        if request.status != CardStatus.PENDING:
            ctx.reply(
                zoom_client,
                f"{label[0].upper()}{label[1:]} {key} was already processed ({request.status.replace('_', ' ')}).",
                NOTE_INFO,
            )
            return

        try:
            result = act(key)
        except Exception as e:
            logger.error(f"Exception in {label} {verb} for {key}: {e}", exc_info=True)
            result = {"success": False, "error": "Unexpected error, see the app logs"}

        request.action = verb
        request.approver_name = ctx.user_name
        request.resolved_at = format_timestamp()
        if result.get("success"):
            request.status = CardStatus.APPROVED if approve else CardStatus.DENIED
            logger.info(f"{label} {key} {'approved' if approve else 'denied'} by {ctx.user_name}")
        elif result.get("already_processed"):
            request.status = CardStatus.ALREADY_PROCESSED
            logger.warning(f"{label} {key} was already processed")
        else:
            request.status = CardStatus.FAILED
            request.status_text = result.get("error") or "Unknown error"
            logger.error(f"Failed to {verb} {label} {key}: {request.status_text}")
        store.save(request)

        try:
            update_card(zoom_client, request)
        except Exception as e:
            logger.error(f"Failed to update {label} card {key}: {e}")
