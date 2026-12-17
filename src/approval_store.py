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
Persistent store for approval requests.

Zoom sends only the clicked button's value, so each request (and the approver's current selections) is kept here, keyed by
approval ID, and written to a JSON file so pending cards survive restarts. The cards the pollers post
have a store each: :class:`~src.models.PEDMRequest` (``pedm_approvals.json``)
and :class:`~src.models.DeviceApprovalRequest` (``device_approvals.json``).
"""

import json
import os
import threading
import time
from contextlib import contextmanager
from typing import Dict, Iterator, List, Tuple, Type

from .logger import logger
from .models import AccessRequest, RequestStatus


# Resolved requests are dropped after this many seconds (default)
RETENTION_SECONDS = 30 * 24 * 3600


class ApprovalStore:
    """Thread-safe, file-backed map of approval_id -> request (``AccessRequest`` by default)."""

    def __init__(self, data_dir: str, filename: str = "approvals.json",
                 model: Type = AccessRequest, final_statuses: Tuple[str, ...] = RequestStatus.FINAL,
                 retention_seconds: int = RETENTION_SECONDS):
        os.makedirs(data_dir, exist_ok=True)
        self.model = model
        self.final_statuses = final_statuses
        self.retention_seconds = retention_seconds
        self.path = os.path.join(data_dir, filename)
        self._lock = threading.RLock()
        self._item_locks: Dict[str, threading.Lock] = {}
        self._items: Dict[str, Dict] = {}
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r") as f:
                self._items = json.load(f) or {}
            logger.info(f"Loaded {len(self._items)} approval request(s) from {self.path}")
        except Exception as e:
            logger.error(f"Could not load approval store {self.path}: {e}")
            self._items = {}

    def _flush(self):
        now = time.time()
        self._items = {
            k: v for k, v in self._items.items()
            if v.get("status") not in self.final_statuses
            or now - v.get("_updated", now) < self.retention_seconds
        }
        tmp_path = self.path + ".tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self._items, f, indent=2)
        os.replace(tmp_path, self.path)

    def save(self, request):
        with self._lock:
            data = request.to_dict()
            data["_updated"] = time.time()
            self._items[request.approval_id] = data
            self._flush()

    def get(self, approval_id: str):
        with self._lock:
            data = self._items.get(approval_id)
            return self.model.from_dict(data) if data else None

    def values(self) -> List:
        """Snapshot of every stored request."""
        with self._lock:
            return [self.model.from_dict(data) for data in self._items.values()]

    def delete(self, approval_id: str):
        with self._lock:
            if self._items.pop(approval_id, None) is not None:
                self._flush()

    @contextmanager
    def locked(self, approval_id: str) -> Iterator:
        """
        Serialize work on one approval (e.g. two approvers clicking at once).
        Yields the current request (or None). Callers must ``save()`` changes.
        """
        with self._lock:
            item_lock = self._item_locks.setdefault(approval_id, threading.Lock())
        with item_lock:
            yield self.get(approval_id)
