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

"""Helpers shared by the form cards (search results, Create New Record, create-secret)."""

from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..logger import logger

_STATE_KEYS = ("checked", "selected", "is_checked", "isChecked", "is_selected", "isSelected")


def _is_unchecked(entry: Dict[str, Any]) -> bool:
    """An option Zoom sent with its state off (``false``, ``"false"`` or ``0``)."""
    return any(key in entry and str(entry[key]).strip().lower() in ("false", "0", "")
               for key in _STATE_KEYS)


def submitted_values(items: List[Dict[str, Any]], choice_prefixes: Iterable[str] = ()) -> Dict[str, str]:
    """
    Read a ``chat_message.submit`` payload's ``submit_items``.

    Returns ``action_id -> value`` for text inputs, and ``prefix -> full value``
    for radio / dropdown choices whose value starts with ``"<prefix>|"``
    (their ``action_id`` isn't reliable, so they're matched by value).
    """
    prefixes = tuple(choice_prefixes)
    values: Dict[str, str] = {}
    for item in items:
        for kind, data in item.items():
            if kind == "actionItem":
                continue
            if kind != "plain_text_input":
                # Choices hold only the card's own values, never typed text, so they're safe to log
                logger.debug(f"Form submit {kind}: {data}")
            # Dropdowns arrive as ``selectedItems``: a list of the chosen options. Checkboxes
            # arrive as ``selected_checkboxes: {"items": [<checked options>], "action_id": ...}``
            # (``items`` empty when unchecked); their options are read the same way.
            entries = list(data) if isinstance(data, list) else [data]
            containers = []
            for entry in list(entries):
                if isinstance(entry, dict):
                    for key in ("items", "selected_options", "selected_items"):
                        if isinstance(entry.get(key), list):
                            entries += entry[key]
                            containers.append(entry)
            for entry in entries:
                if not isinstance(entry, dict) or _is_unchecked(entry) or any(entry is c for c in containers):
                    continue  # a container isn't a choice: only its options are
                value = (entry.get("value")
                         or (entry.get("selected_option") or {}).get("value")
                         or (entry.get("selected_item") or {}).get("value") or "")
                if not isinstance(value, str):
                    continue
                prefix = next((p for p in prefixes if value.startswith(f"{p}|")), None)
                if prefix:
                    values[prefix] = value
                elif entry.get("action_id"):
                    values[entry["action_id"]] = value
    return values


PASSWORD_CONFLICT = "Clear the Password field or uncheck Auto-generate password."


def password_choice(password: str, generate: bool) -> Tuple[Optional[str], bool, Optional[str]]:
    """
    ``(password, generate_password, error)`` for ``create_record``. With Auto-generate
    password checked Keeper generates one (``password=$GEN``); unchecked, the typed password
    is used and a blank one means no password. Checked with a typed password is an error,
    never a guess.
    """
    if generate:
        return (None, False, PASSWORD_CONFLICT) if password else (None, True, None)
    return (password or None), False, None


def password_mode(password: Optional[str], generate_password: bool) -> str:
    """How the password was chosen, for logs (never the password itself)."""
    return "auto-generated" if generate_password else ("typed" if password else "empty")
