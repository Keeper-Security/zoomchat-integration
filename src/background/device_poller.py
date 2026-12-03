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
Background polling for Cloud SSO device approval requests.

Every ``device_approval.polling_interval_in_sec`` the poller runs
``device-approve --reload --format=json`` and posts a card for each device waiting
for admin approval. Cards are kept in ``data/device_approvals.json``; see
:mod:`~src.background.approval_poller` for restarts, clean-up and back-off.

A device keeps its device ID when it asks again (for example after a denial), so a
listed device with a different request date than its stored card gets a new card.
"""

from ..approval_store import ApprovalStore
from ..models import CardStatus, DeviceApprovalRequest
from ..views import post_device_card
from .approval_poller import CARD_RETENTION_SECONDS, ApprovalPoller


def open_device_store(data_dir: str) -> ApprovalStore:
    """Store of Cloud SSO device approval cards (``device_approvals.json``)."""
    return ApprovalStore(data_dir, "device_approvals.json", model=DeviceApprovalRequest,
                         final_statuses=CardStatus.FINAL, retention_seconds=CARD_RETENTION_SECONDS)


class DeviceApprovalPoller(ApprovalPoller):
    name = "Device approval"
    label = "device approval request"
    key_field = "device_id"

    def fetch_pending(self):
        return self.keeper_client.get_pending_device_approvals()

    def parse(self, data):
        return DeviceApprovalRequest.from_commander(data)

    def post_card(self, request):
        return post_device_card(self.zoom_client, request)

    def is_same_request(self, known, data):
        return known.date == str(data.get("date") or "")
