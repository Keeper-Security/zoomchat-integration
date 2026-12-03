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
KSM (Keeper Secrets Manager) configuration loading.

``zoom-app-setup`` stores the configuration in two vault records and passes
their UIDs to the app container with the KSM client config:

- ``COMMANDER_RECORD``: ``service_url`` and ``api_key`` (written by Service Mode)
- ``ZOOM_RECORD``: ``zoom_client_id``, ``zoom_client_secret``, ``zoom_bot_jid``,
  ``zoom_secret_token``, ``zoom_approvals_channel_jid``, ``zoom_public_endpoint_url``
  and, when present, ``pedm_enabled``, ``pedm_polling_interval``,
  ``device_approval_enabled``, ``device_approval_polling_interval``

A JSON object in a record's notes, keyed by the same field names, overrides the fields.
"""

import base64
import json
import os
import tempfile
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from .logger import logger
from .utils import fix_service_url_for_docker

OAUTH_CALLBACK_PATH = "/zoom/oauth/callback"

# Zoom record field -> zoom config key
ZOOM_FIELDS = {
    "zoom_client_id": "client_id",
    "zoom_client_secret": "client_secret",
    "zoom_bot_jid": "bot_jid",
    "zoom_secret_token": "secret_token",
    "zoom_approvals_channel_jid": "approvals_channel_jid",
}
REQUIRED_ZOOM_KEYS = tuple(ZOOM_FIELDS.values())


def check_ksm_dependency() -> bool:
    """Check if keeper_secrets_manager_core is installed."""
    try:
        import keeper_secrets_manager_core  # type: ignore[import-untyped]  # noqa: F401
        return True
    except ImportError:
        logger.warning("keeper_secrets_manager_core is not installed")
        return False


def is_base64_config(input_str: str) -> bool:
    """Detect if input is base64-encoded JSON (otherwise it is a file path)."""
    if not input_str:
        return False

    if (input_str.startswith('/') or input_str.startswith('./') or
            input_str.startswith('../') or input_str.startswith('~') or
            os.path.isfile(input_str)):
        return False

    try:
        json.loads(base64.b64decode(input_str, validate=True).decode('utf-8'))
        return True
    except Exception:
        return False


def process_ksm_config(ksm_config_input: str) -> Optional[str]:
    """Decode a base64 KSM config into a private temporary file, or return the given file path."""
    if not ksm_config_input:
        return None

    if is_base64_config(ksm_config_input):
        try:
            config_data = json.loads(base64.b64decode(ksm_config_input).decode('utf-8'))
            if not isinstance(config_data, dict):
                logger.error("Invalid KSM config format - must be a JSON object")
                return None

            ksm_dir = tempfile.mkdtemp(prefix="ksm_")
            config_path = os.path.join(ksm_dir, "ksm-config.json")
            fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(config_data, f, indent=2, ensure_ascii=False)
            return config_path
        except Exception as e:
            logger.error(f"Failed to process KSM config: {e}")
            return None

    if os.path.isfile(ksm_config_input):
        return ksm_config_input
    logger.error("KSM config file not found")
    return None


def _initialize_secrets_manager(ksm_config_path: Optional[str] = None):
    if not check_ksm_dependency():
        return None
    try:
        from keeper_secrets_manager_core import SecretsManager  # type: ignore[import-untyped]
        from keeper_secrets_manager_core.storage import FileKeyValueStorage  # type: ignore[import-untyped]

        if not ksm_config_path or not os.path.exists(ksm_config_path):
            logger.error("KSM config file not found")
            return None
        return SecretsManager(config=FileKeyValueStorage(ksm_config_path))
    except Exception as e:
        logger.error(f"Failed to initialize SecretsManager: {e}")
        return None


def get_secret_by_uid_or_title(secrets_manager, record_identifier: str):
    """Get a record by UID first, then by title."""
    try:
        secrets = secrets_manager.get_secrets([record_identifier])
        if secrets:
            return secrets[0]
        logger.debug(f"Record not found by UID: {record_identifier}, trying title lookup...")
    except Exception as e:
        logger.debug(f"UID lookup failed for {record_identifier}: {e}, trying title lookup...")

    try:
        secrets = secrets_manager.get_secrets_by_title(record_identifier)
        if not secrets:
            logger.error(f"Record not found by UID or title: {record_identifier}")
            return None
        if len(secrets) > 1:
            logger.error(f"Multiple records found with title '{record_identifier}' "
                         f"({len(secrets)} records). Please use UID or a unique title.")
            return None
        logger.info(f"Found record by title: {record_identifier}")
        return secrets[0]
    except Exception as e:
        logger.error(f"Failed to lookup record by title '{record_identifier}': {e}")
        return None


def _unwrap(value: Any) -> Optional[str]:
    """First scalar of a KSM field value (fields are lists of values)."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        return _unwrap(value[0]) if value else None
    if isinstance(value, (str, int, float, bool)):
        text = str(value).strip()
        return text or None
    if hasattr(value, 'value'):
        return _unwrap(value.value)
    return None


def _extract_field_value(secret, label: str) -> Optional[str]:
    """Value of a standard or custom field by label (``_`` / ``-`` and case variants accepted)."""
    variations = []
    for candidate in (label, label.replace('_', '-'), label.replace('-', '_'), label.lower(), label.upper()):
        if candidate not in variations:
            variations.append(candidate)

    for candidate in variations:
        for getter_name in ('field', 'custom_field'):
            getter = getattr(secret, getter_name, None)
            if getter is None:
                continue
            try:
                # Both getters raise ValueError for a missing field
                value = _unwrap(getter(candidate, single=True))
            except Exception:
                value = None
            if value:
                return value
    return None


def _notes_json(secret) -> Dict[str, Any]:
    """JSON object stored in the record's notes, if any."""
    notes = (getattr(secret, 'dict', None) or {}).get('notes')
    if not notes:
        return {}
    try:
        data = json.loads(notes)
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


def _record_values(secret, labels) -> Dict[str, Optional[str]]:
    """Field values for ``labels``; a JSON object in the notes overrides them."""
    values = {label: _extract_field_value(secret, label) for label in labels}
    for label, value in _notes_json(secret).items():
        if label in values and value not in (None, ""):
            values[label] = _unwrap(value)
    return values


def _as_bool(value: str) -> bool:
    return str(value).strip().lower() in ('true', '1', 'yes')


def _as_interval(value: str) -> int:
    try:
        return int(value)
    except (ValueError, TypeError):
        return 120


def oauth_redirect_from_endpoint(public_endpoint_url: Optional[str]) -> Optional[str]:
    """``https://<host>/zoom/oauth/callback`` for the public endpoint configured on the Zoom app."""
    if not public_endpoint_url:
        return None
    parts = urlsplit(public_endpoint_url)
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}{OAUTH_CALLBACK_PATH}"


def fetch_credentials_from_ksm(
    ksm_config: Optional[str] = None,
    commander_record_title: Optional[str] = None,
    zoom_record_title: Optional[str] = None,
) -> Dict[str, Any]:
    """Fetch configuration sections (``keeper``, ``zoom``, ``pedm``, ``device_approval``) from KSM records."""
    config_data: Dict[str, Any] = {}

    if not check_ksm_dependency():
        logger.warning("KSM not available, skipping KSM credential fetch")
        return config_data

    ksm_config_path = process_ksm_config(ksm_config) if ksm_config else None
    if ksm_config and not ksm_config_path:
        logger.error("Failed to process KSM config")
        return config_data

    secrets_manager = _initialize_secrets_manager(ksm_config_path=ksm_config_path)
    if not secrets_manager:
        logger.error("Failed to initialize SecretsManager")
        return config_data

    if commander_record_title:
        try:
            secret = get_secret_by_uid_or_title(secrets_manager, commander_record_title)
            if secret:
                values = _record_values(secret, ('service_url', 'api_key'))
                keeper_config = {}
                if values['service_url']:
                    keeper_config['service_url'] = fix_service_url_for_docker(values['service_url'])
                if values['api_key']:
                    keeper_config['api_key'] = values['api_key']
                if keeper_config:
                    config_data['keeper'] = keeper_config
                else:
                    logger.warning("No Keeper config extracted from KSM record")
        except Exception as e:
            logger.error(f"Failed to fetch commander record: {e}")

    if zoom_record_title:
        try:
            secret = get_secret_by_uid_or_title(secrets_manager, zoom_record_title)
            if secret:
                labels = tuple(ZOOM_FIELDS) + (
                    'zoom_public_endpoint_url', 'pedm_enabled', 'pedm_polling_interval',
                    'device_approval_enabled', 'device_approval_polling_interval',
                )
                values = _record_values(secret, labels)

                zoom_config = {key: values[label] for label, key in ZOOM_FIELDS.items() if values[label]}
                redirect = oauth_redirect_from_endpoint(values['zoom_public_endpoint_url'])
                if redirect:
                    zoom_config['oauth_redirect_url'] = redirect
                missing = [key for key in REQUIRED_ZOOM_KEYS if key not in zoom_config]
                if missing:
                    logger.warning(f"Missing Zoom fields in KSM record: {missing}")
                if zoom_config:
                    config_data['zoom'] = zoom_config
                else:
                    logger.warning("No Zoom config extracted from KSM record")

                for section, enabled, interval in (
                    ('pedm', 'pedm_enabled', 'pedm_polling_interval'),
                    ('device_approval', 'device_approval_enabled', 'device_approval_polling_interval'),
                ):
                    section_config = {}
                    if values[enabled] is not None:
                        section_config['enabled'] = _as_bool(values[enabled])
                    if values[interval]:
                        section_config['polling_interval_in_sec'] = _as_interval(values[interval])
                    if section_config:
                        config_data[section] = section_config
        except Exception as e:
            logger.error(f"Failed to fetch zoom record: {e}")

    fetched = [name for section, name in (('keeper', "Service Mode Credentials"), ('zoom', "Zoom Credentials"))
               if section in config_data]
    if fetched:
        logger.info(f"Credentials fetched successfully from KSM vault: {', '.join(fetched)}")
    return config_data
