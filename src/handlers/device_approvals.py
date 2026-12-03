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
Approve / Deny Device buttons on Cloud SSO device approval cards.

Anyone in the approvals channel can act; the user's device finishes signing in
(or is refused) without a DM from the app.
"""

from typing import Any, Dict

from ..views import ACTION_DEVICE_APPROVE, ACTION_DEVICE_DENY, update_device_card
from .polled_approvals import clicked_action, run_card_action


def is_device_action(payload: Dict[str, Any]) -> bool:
    return clicked_action(payload)[0] in (ACTION_DEVICE_APPROVE, ACTION_DEVICE_DENY)


def handle_device_action(payload: Dict[str, Any], zoom_client, config, keeper_client, store):
    """Approve or deny a device; ``store`` holds the device approval cards."""
    approve = clicked_action(payload)[0] == ACTION_DEVICE_APPROVE
    run_card_action(
        payload, zoom_client, config, store, approve=approve, label="device approval request",
        act=keeper_client.approve_device if approve else keeper_client.deny_device,
        update_card=update_device_card,
    )
