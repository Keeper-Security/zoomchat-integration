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

"""Data models for Keeper Zoom Integration."""

import json
from datetime import datetime, timedelta
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Union


class RequestType(Enum):
    """Type of access request."""
    RECORD = "record"
    FOLDER = "folder"
    ONE_TIME_SHARE = "one_time_share"


class PermissionLevel(Enum):
    """Permission levels for Classic record and shared folder access."""

    # Record permissions
    VIEW_ONLY = "view_only"
    CAN_EDIT = "can_edit"
    CAN_SHARE = "can_share"
    EDIT_AND_SHARE = "edit_and_share"
    CHANGE_OWNER = "change_owner"

    # Shared folder permissions
    NO_PERMISSIONS = "no_permissions"
    MANAGE_USERS = "manage_users"
    MANAGE_RECORDS = "manage_records"
    MANAGE_ALL = "manage_all"


# Record permissions that are always permanent (no duration)
PERMANENT_ONLY_PERMISSIONS = (
    PermissionLevel.CAN_SHARE,
    PermissionLevel.EDIT_AND_SHARE,
    PermissionLevel.CHANGE_OWNER,
)

# Shared folder permissions that are always permanent (no duration)
FOLDER_PERMANENT_ONLY_PERMISSIONS = (
    PermissionLevel.MANAGE_USERS,
    PermissionLevel.MANAGE_ALL,
)


class NSFPermissionRole(Enum):
    """
    Role-based permissions for Nested Share Folder (NSF) records.
    """

    VIEWER = "viewer"
    SHARE_MANAGER = "share-manager"
    CONTENT_MANAGER = "content-manager"
    CONTENT_SHARE_MANAGER = "content-share-manager"
    FULL_MANAGER = "full-manager"
    TRANSFER_OWNER = "owner"


class RequestStatus:
    """Lifecycle states of an approval request."""
    PENDING = "pending"
    PROCESSING = "processing"
    APPROVED = "approved"
    DENIED = "denied"
    INVITATION_SENT = "invitation_sent"
    OWNER = "owner"
    FAILED = "failed"

    FINAL = (APPROVED, DENIED, INVITATION_SENT, OWNER, FAILED)


@dataclass
class KeeperRecord:
    """Represents a Keeper record."""

    uid: str
    """Unique identifier for the record"""

    title: str
    """Record title"""

    record_type: str
    """Type of record (e.g., 'login', 'pamUser')"""

    folder_uid: Optional[str] = None
    """UID of parent folder"""

    notes: Optional[str] = None
    """Record notes/description"""

    is_nsf: bool = False
    """
    True if this record is a Nested Share Folder (NSF) record (lives
    inside a nested share subfolder).
    """

    @property
    def display_name(self) -> str:
        """Get display name for UI."""
        return f"{self.title} ({self.uid[:8]}...)"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'KeeperRecord':
        return cls(
            uid=data.get('uid', ''),
            title=data.get('title', ''),
            record_type=data.get('record_type', 'login'),
            folder_uid=data.get('folder_uid'),
            notes=data.get('notes'),
            is_nsf=bool(data.get('is_nsf', False)),
        )


@dataclass
class KeeperFolder:
    """Represents a Keeper shared folder or Nested Share Folder."""

    uid: str
    name: str
    folder_type: str = "shared_folder"
    is_nsf: bool = False

    is_pam: bool = False
    """Classic shared folder whose PAM User records support rotate-on-expire"""

    @property
    def title(self) -> str:
        return self.name

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'KeeperFolder':
        return cls(
            uid=data.get('uid', ''),
            name=data.get('name') or data.get('title', ''),
            folder_type=data.get('folder_type', 'shared_folder'),
            is_nsf=bool(data.get('is_nsf', False)),
            is_pam=bool(data.get('is_pam', False)),
        )


@dataclass
class AccessRequest:
    """
    Represents a record or folder access request and the approver's current choices.

    Zoom sends only the clicked value on a button click (no request data or
    dropdown state), so the full request lives here and is persisted by
    :class:`~src.approval_store.ApprovalStore`.
    """

    approval_id: str
    """Unique identifier for this approval request"""

    requester_id: str
    """Zoom user ID of requester"""

    requester_jid: str
    """Zoom user JID of requester (used to DM them)"""

    requester_name: str
    """Zoom display name of requester"""

    identifier: str
    """UID or description of the requested record or folder"""

    is_uid: bool
    """True if identifier is a UID, False if it's a description"""

    justification: str
    """Reason for requesting access"""

    created_at: str
    """When the request was created (display string)"""

    account_id: str = ""
    """Zoom account ID the request came from"""

    requester_email: Optional[str] = None
    """Requester email when Zoom included it in the event payload"""

    request_type: str = RequestType.RECORD.value

    channel_jid: str = ""
    """Approvals channel JID the card was posted to"""

    message_id: Optional[str] = None
    """Zoom message ID of the approval card"""

    status: str = RequestStatus.PENDING

    # Approver selections
    selected: Optional[Dict[str, Any]] = None
    """Item the approver is granting (KeeperRecord or KeeperFolder as dict)"""

    permission: Optional[str] = None
    """PermissionLevel or NSFPermissionRole value"""

    duration: str = "5m"
    """Duration of access (e.g., "5m", "1h", "24h", "7d", "permanent")"""

    rotate_on_expire: bool = True
    """PAM User records / folders only: rotate credentials when access expires"""

    # Description (non-UID) requests
    searched: bool = False
    search_results: List[Dict[str, Any]] = field(default_factory=list)

    search_query: Optional[str] = None
    """What the approver last searched for (defaults to ``identifier``)"""

    search_total: int = 0
    """Matches Commander found; ``search_results`` keeps at most a dropdown's worth"""

    banner: Optional[str] = None
    """Warning shown on the card (e.g., last approval attempt failed)"""

    # Approver-created record ("Create New Record" on the search results)
    creating_record: bool = False
    """Card is showing the Create New Record form"""

    new_record_classic: bool = False
    """Permission model chosen on the form (Classic shows the self-destruct option)"""

    created_record_uid: Optional[str] = None
    """Record the approver created for this request"""

    self_destruct: Optional[str] = None
    """Self-destruct duration of ``created_record_uid``; its grant is View Only for that long"""

    # Resolution
    approver_name: Optional[str] = None
    resolved_at: Optional[str] = None
    status_text: Optional[str] = None
    expires_at: Optional[str] = None
    """Expiry as shown on the channel card (server timezone)"""

    expires_ts: Optional[float] = None
    """Expiry as a Unix timestamp, so DMs can show it in the reader's own timezone"""
    rotate_scheduled: bool = False

    @property
    def is_folder(self) -> bool:
        return self.request_type == RequestType.FOLDER.value

    @property
    def is_one_time_share(self) -> bool:
        return self.request_type == RequestType.ONE_TIME_SHARE.value

    @property
    def current_query(self) -> str:
        return self.search_query or self.identifier

    @property
    def item_noun(self) -> str:
        """"record" or "folder", for card and message text."""
        return "folder" if self.is_folder else "record"

    def item_from_dict(self, data: Dict[str, Any]):
        return KeeperFolder.from_dict(data) if self.is_folder else KeeperRecord.from_dict(data)

    @property
    def selected_item(self) -> Optional[Union[KeeperRecord, KeeperFolder]]:
        return self.item_from_dict(self.selected) if self.selected else None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'AccessRequest':
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


class CardStatus:
    """States of a card posted by a poller (PEDM and Cloud SSO device approvals)."""
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    ALREADY_PROCESSED = "already_processed"
    """Approved, denied or expired outside Zoom before the approver clicked"""
    FAILED = "failed"

    FINAL = (APPROVED, DENIED, ALREADY_PROCESSED, FAILED)


@dataclass
class PolledApproval:
    """
    Approval card state shared by requests the app polls Commander for. Subclasses add the
    request fields; both are persisted by :class:`~src.approval_store.ApprovalStore`.
    """

    status: str = CardStatus.PENDING
    channel_jid: str = ""
    message_id: Optional[str] = None
    account_id: str = ""
    user_jid: str = ""
    """Zoom user the card is sent on behalf of (the user who added the app)"""

    action: Optional[str] = None
    """``approve`` or ``deny``: the button that resolved the card"""

    approver_name: Optional[str] = None
    resolved_at: Optional[str] = None
    status_text: Optional[str] = None
    """Commander error when ``status`` is ``failed``"""

    gone_at: Optional[float] = None
    """When Commander stopped listing the request as pending while the card was still open"""

    @property
    def approval_id(self) -> str:
        raise NotImplementedError

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})


def _info_value(entries: List[str], key: str) -> str:
    """Value of ``key=...`` in Commander's ``account_info`` / ``application_info`` arrays."""
    prefix = f"{key}="
    for entry in entries or []:
        if isinstance(entry, str) and entry.startswith(prefix):
            return entry[len(prefix):]
    return ""


@dataclass
class PEDMRequest(PolledApproval):
    """A pending privilege elevation request from ``epm approval list``."""

    approval_uid: str = ""
    """PEDM approval request UID (``epm approval action --approve/--deny <uid>``)"""

    approval_type: str = ""
    """``CommandLine`` or ``PrivilegeElevation``"""

    agent_uid: str = ""
    """UID of the PEDM agent on the endpoint"""

    username: str = ""
    """Endpoint account requesting elevation (not a Zoom user)"""

    command: str = ""
    file_name: str = ""
    file_path: str = ""
    description: str = ""
    justification: str = ""

    expire_in: int = 30
    """Minutes after ``created`` until the request expires"""

    created: str = ""
    """ISO timestamp from Commander"""

    @property
    def approval_id(self) -> str:
        return self.approval_uid

    @property
    def full_path(self) -> str:
        if not (self.file_path and self.file_name):
            return self.command or "Unknown"
        separator = '\\' if '\\' in self.file_path or ':' in self.file_path else '/'
        return f"{self.file_path.rstrip(separator)}{separator}{self.file_name}"

    @property
    def created_datetime(self) -> Optional[datetime]:
        try:
            return datetime.fromisoformat(self.created.replace('Z', '+00:00'))
        except (ValueError, AttributeError):
            return None

    @property
    def expires_datetime(self) -> Optional[datetime]:
        created = self.created_datetime
        return created + timedelta(minutes=self.expire_in) if created else None

    @classmethod
    def from_commander(cls, data: Dict[str, Any]) -> 'PEDMRequest':
        """Parse one entry of ``epm approval list --format=json``."""
        app_info = data.get('application_info') or []

        justification = ""
        raw = data.get('justification') or ""
        if raw:
            try:
                parsed = json.loads(raw) if isinstance(raw, str) else raw
                justification = parsed.get('text', '') if isinstance(parsed, dict) else str(raw)
            except (ValueError, TypeError):
                justification = str(raw)

        try:
            expire_in = int(data.get('expire_in') or 30)
        except (ValueError, TypeError):
            expire_in = 30

        return cls(
            approval_uid=str(data.get('approval_uid') or ''),
            approval_type=str(data.get('approval_type') or ''),
            agent_uid=str(data.get('agent_uid') or ''),
            username=_info_value(data.get('account_info'), 'Username'),
            command=_info_value(app_info, 'CommandLine'),
            file_name=_info_value(app_info, 'FileName'),
            file_path=_info_value(app_info, 'FilePath'),
            description=_info_value(app_info, 'Description'),
            justification=justification,
            expire_in=expire_in,
            created=str(data.get('created') or ''),
        )


@dataclass
class DeviceApprovalRequest(PolledApproval):
    """A Cloud SSO device waiting for admin approval (``device-approve --reload --format=json``)."""

    device_id: str = ""
    """Commander's short device ID (``device-approve --approve/--deny <device_id>``)"""

    email: str = ""
    """Keeper user the device belongs to"""

    device_name: str = ""
    device_type: str = ""
    ip_address: str = ""
    client_version: str = ""
    location: str = ""

    date: str = ""
    """When the device asked for approval (UTC, ``YYYY-MM-DD HH:MM:SS``). The device ID stays the
    same when a device asks again, so a new date means a new request."""

    @property
    def approval_id(self) -> str:
        return self.device_id

    @classmethod
    def from_commander(cls, data: Dict[str, Any]) -> 'DeviceApprovalRequest':
        def text(key: str) -> str:
            return str(data.get(key) or '')

        return cls(
            device_id=text('device_id'),
            email=text('email'),
            device_name=text('device_name'),
            device_type=text('device_type'),
            ip_address=text('ip_address'),
            client_version=text('client_version'),
            location=text('location'),
            date=text('date'),
        )
