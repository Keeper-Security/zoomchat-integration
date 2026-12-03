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
Background polling for PEDM (Endpoint Privilege Manager) approval requests.

Every ``pedm.polling_interval_in_sec`` the poller runs ``epm sync-down`` and
``epm approval list --type pending`` and posts a card for each new request.
Cards are kept in ``data/pedm_approvals.json``; see
:mod:`~src.background.approval_poller` for restarts, clean-up and back-off.
PEDM requests expire within minutes, so a card older than 7 days can only ever
answer "Already processed".
"""

from ..approval_store import ApprovalStore
from ..models import CardStatus, PEDMRequest
from ..views import post_pedm_card
from .approval_poller import CARD_RETENTION_SECONDS, ApprovalPoller

PEDM_RETENTION_SECONDS = CARD_RETENTION_SECONDS


def open_pedm_store(data_dir: str) -> ApprovalStore:
    """Store of PEDM approval cards (``pedm_approvals.json``)."""
    return ApprovalStore(data_dir, "pedm_approvals.json", model=PEDMRequest,
                         final_statuses=CardStatus.FINAL, retention_seconds=PEDM_RETENTION_SECONDS)


class PEDMPoller(ApprovalPoller):
    name = "PEDM"
    label = "PEDM request"
    key_field = "approval_uid"

    def fetch_pending(self):
        return self.keeper_client.get_pending_pedm_requests()

    def parse(self, data):
        return PEDMRequest.from_commander(data)

    def post_card(self, request):
        return post_pedm_card(self.zoom_client, request)
