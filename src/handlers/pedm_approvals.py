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
Approve / Deny buttons on PEDM (Endpoint Privilege Manager) approval cards.

The requester is an endpoint account, not a Zoom user: anyone in the approvals channel
can act, and the PEDM agent tells the requester the outcome.
"""

from typing import Any, Dict

from ..views import ACTION_PEDM_APPROVE, ACTION_PEDM_DENY, update_pedm_card
from .polled_approvals import clicked_action, run_card_action


def is_pedm_action(payload: Dict[str, Any]) -> bool:
    return clicked_action(payload)[0] in (ACTION_PEDM_APPROVE, ACTION_PEDM_DENY)


def handle_pedm_action(payload: Dict[str, Any], zoom_client, config, keeper_client, store):
    """Approve or deny a PEDM request; ``store`` holds the PEDM cards."""
    approve = clicked_action(payload)[0] == ACTION_PEDM_APPROVE
    run_card_action(
        payload, zoom_client, config, store, approve=approve, label="PEDM request",
        act=keeper_client.approve_pedm_request if approve else keeper_client.deny_pedm_request,
        update_card=update_pedm_card,
    )
