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
Shared background polling for requests that arrive from Commander rather than from Zoom
(PEDM requests, Cloud SSO device approvals).

Every interval the poller asks Commander for pending requests and posts a card to the
approvals channel for each request that has no card yet.

- Posted cards are kept in a JSON store, so a restart doesn't post them again. A card is
  dropped 7 days after it was resolved or Commander stopped listing it.
- A failed poll never stops polling: the wait doubles after each failure in a row
  (up to ``MAX_BACKOFF_SECONDS``) and returns to the interval after a good poll.
"""

import threading
import time
from typing import Any, Dict, List, Optional, Set

from ..logger import logger
from ..models import CardStatus, PolledApproval

MAX_BACKOFF_SECONDS = 30 * 60
CARD_RETENTION_SECONDS = 7 * 24 * 3600


class ApprovalPoller:
    """Base poller; subclasses say how to list, parse and post their requests."""

    name = "Approval"
    """Log label for the poller ("PEDM", "Device approval")"""

    label = "approval request"
    """Log label for one request"""

    key_field = ""
    """Field of Commander's list entries that identifies a request (the store key)"""

    def __init__(self, zoom_client, keeper_client, config, store, interval: int = 120):
        self.zoom_client = zoom_client
        self.keeper_client = keeper_client
        self.config = config
        self.store = store
        self.interval = interval
        self._stop = threading.Event()
        self.thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Subclass hooks
    # ------------------------------------------------------------------

    def fetch_pending(self) -> Optional[List[Dict[str, Any]]]:
        """Pending requests from Commander, ``[]`` for none, ``None`` when Commander could not be asked."""
        raise NotImplementedError

    def parse(self, data: Dict[str, Any]) -> PolledApproval:
        raise NotImplementedError

    def post_card(self, request: PolledApproval) -> str:
        """Post the request's card; returns the Zoom message ID."""
        raise NotImplementedError

    def is_same_request(self, known: PolledApproval, data: Dict[str, Any]) -> bool:
        """False when a listed entry is a new request that reuses a stored key."""
        return True

    # ------------------------------------------------------------------
    # Thread
    # ------------------------------------------------------------------

    @property
    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def start(self, initial_delay: float = 0):
        """
        Start the background polling thread. ``initial_delay`` postpones the first poll, so two
        pollers don't send their Commander commands at the same moment (Service Mode runs one at a time).
        """
        if self.running:
            logger.warning(f"{self.name} poller already running")
            return
        self._stop.clear()
        thread_name = f"{self.name.lower().replace(' ', '-')}-poller"
        self.thread = threading.Thread(target=self._poll_loop, args=(initial_delay,), name=thread_name, daemon=True)
        self.thread.start()
        first = f", first poll in {initial_delay:.0f}s" if initial_delay else ""
        logger.info(f"{self.name} poller started (interval: {self.interval}s{first})")

    def stop(self):
        """Stop the background polling thread."""
        if not self.running:
            return
        self._stop.set()
        self.thread.join(timeout=5)
        logger.info(f"{self.name} poller stopped")

    def next_delay(self, failures: int) -> int:
        """Seconds until the next poll after ``failures`` failed polls in a row."""
        if failures <= 0:
            return self.interval
        return min(self.interval * 2 ** min(failures - 1, 10), max(self.interval, MAX_BACKOFF_SECONDS))

    def _poll_loop(self, initial_delay: float = 0):
        failures = 0
        if initial_delay and self._stop.wait(initial_delay):
            return  # stopped before the first poll
        while not self._stop.is_set():
            try:
                ok = self.poll_once()
            except Exception as e:
                logger.error(f"{self.name} polling error: {e}", exc_info=True)
                ok = False

            if ok:
                if failures:
                    logger.info(f"{self.name} polling recovered after {failures} failed poll(s)")
                failures = 0
            else:
                failures += 1
                logger.warning(
                    f"{self.name} poll failed ({failures} in a row); next poll in {self.next_delay(failures)}s"
                )
            self._stop.wait(self.next_delay(failures))

    # ------------------------------------------------------------------
    # Polling
    # ------------------------------------------------------------------

    def poll_once(self) -> bool:
        """
        One poll: post cards for new pending requests. Returns False when Commander
        could not be asked (the stored cards are left as they are).
        """
        pending = self.fetch_pending()
        if pending is None:
            return False

        current: Set[str] = set()
        for data in pending:
            key = (data or {}).get(self.key_field)
            if not key:
                continue
            current.add(key)
            with self.store.locked(key) as known:
                if known is None or not self.is_same_request(known, data):
                    logger.info(f"New {self.label} detected: {key}")
                    self._post(data)
                elif known.gone_at:
                    # Listed again after a poll that missed it: the card is still valid
                    known.gone_at = None
                    self.store.save(known)

        self._forget_resolved(current)
        return True

    def _post(self, data: Dict[str, Any]):
        """Post a card for one request and store it; on failure it is retried next poll."""
        key = data.get(self.key_field)
        try:
            request = self.parse(data)
        except Exception as e:
            logger.error(f"Failed to parse {self.label} {key}: {e}")
            return

        channel = self.config.zoom.approvals_channel_jid
        if not channel:
            logger.warning(f"{self.label.capitalize()} {key} not posted: zoom.approvals_channel_jid is not set")
            return
        owner = self.zoom_client.get_app_owner()
        if not owner:
            logger.warning(
                f"{self.label.capitalize()} {key} not posted: no Zoom OAuth token to send it with. "
                f"Add (or re-add) the app so Zoom redirects to /zoom/oauth/callback."
            )
            return

        request.channel_jid = channel
        request.account_id, request.user_jid = owner
        try:
            request.message_id = self.post_card(request)
        except Exception as e:
            logger.error(f"Failed to post {self.label} {key}: {e}")
            return
        self.store.save(request)
        logger.info(f"Posted {self.label} {key} to the approvals channel")

    def _forget_resolved(self, current: Set[str]):
        """
        Open cards whose request Commander no longer lists (resolved outside Zoom or expired)
        keep their buttons: a click gets "Already processed". They are dropped from the store
        after the store's retention period.
        """
        now = time.time()
        for stale in self.store.values():
            if stale.status != CardStatus.PENDING or stale.approval_id in current:
                continue
            with self.store.locked(stale.approval_id) as request:
                if request is None or request.status != CardStatus.PENDING:
                    continue
                if not request.gone_at:
                    request.gone_at = now
                    self.store.save(request)
                elif now - request.gone_at > self.store.retention_seconds:
                    logger.debug(f"Dropping {self.label} {request.approval_id} (no longer pending)")
                    self.store.delete(request.approval_id)
