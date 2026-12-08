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
            # Dropdowns arrive as ``selectedItems``: a list of the chosen options. Checkboxes
            # may nest their checked options, so those are read the same way.
            entries = list(data) if isinstance(data, list) else [data]
            for entry in list(entries):
                if isinstance(entry, dict):
                    for key in ("selected_options", "selected_items"):
                        if isinstance(entry.get(key), list):
                            entries += entry[key]
            for entry in entries:
                if not isinstance(entry, dict) or entry.get("checked") is False or entry.get("selected") is False:
                    continue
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


def wants_generated_password(password: str) -> bool:
    """A blank password or ``$GEN`` means Commander generates one (``password=$GEN``)."""
    return not password or password.upper() == "$GEN"


PASSWORD_CONFLICT = "Clear the Password field or uncheck Leave password empty."


def password_choice(password: str, leave_empty: bool) -> Tuple[Optional[str], bool, Optional[str]]:
    """
    ``(password, generate_password, error)`` for ``create_record``. With Leave password
    empty checked the record has no password field; otherwise a blank Password (or
    ``$GEN``) is generated. Checked with a typed password is an error, never a guess.
    """
    if leave_empty:
        return (None, False, PASSWORD_CONFLICT) if password else (None, False, None)
    if wants_generated_password(password):
        return None, True, None
    return password, False, None


def password_mode(password: Optional[str], generate_password: bool) -> str:
    """How the password was chosen, for logs (never the password itself)."""
    return "auto-generated" if generate_password else ("typed" if password else "empty")
