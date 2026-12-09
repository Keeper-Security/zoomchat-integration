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
Logging configuration for Keeper Zoom App.

Console (stdout) plus ``logs/keeper_zoom.log``. The file is rotated by size: at
``LOG_MAX_BYTES`` (default 10 MB) it is renamed ``keeper_zoom.log.1`` and so on,
keeping ``LOG_BACKUP_COUNT`` old files (default 5).
"""

import logging
import os
import re
import sys
from logging.handlers import RotatingFileHandler
from typing import Optional

DEFAULT_LOG_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_LOG_BACKUP_COUNT = 5


class KeeperFormatter(logging.Formatter):
    """Custom formatter that matches the existing [LEVEL] prefix style."""

    FORMATS = {
        logging.DEBUG: "[DEBUG] %(message)s",
        logging.INFO: "[INFO] %(message)s",
        logging.WARNING: "[WARN] %(message)s",
        logging.ERROR: "[ERROR] %(message)s",
        logging.CRITICAL: "[CRITICAL] %(message)s",
    }

    def format(self, record):
        log_fmt = self.FORMATS.get(record.levelno, "[%(levelname)s] %(message)s")
        formatter = logging.Formatter(log_fmt)
        return formatter.format(record)


_CONTROL_CHARS = re.compile(r'[\r\n\x00-\x08\x0b-\x1f\x7f]')


class SingleLineFilter(logging.Filter):
    """
    Log injection guard: user text (titles, search terms, justifications) can't add lines that
    look like separate log entries. Line breaks and other control characters in the message become
    spaces; tracebacks (``exc_info``) are formatted separately and keep their lines.
    """

    def filter(self, record):
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = _CONTROL_CHARS.sub(' ', message)
        if cleaned != message or record.args:
            record.msg, record.args = cleaned, None
        return True


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
        return value if value >= 0 else default
    except (TypeError, ValueError):
        return default


def setup_logger(
    name: str = "keeper",
    level: int = logging.DEBUG,
    log_file: Optional[str] = None,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
) -> logging.Logger:
    """
    Set up and return the Keeper logger. ``log_file`` is rotated at ``max_bytes``
    with ``backup_count`` old files kept (``max_bytes`` 0 disables rotation).
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)
    # waitress configures the root logger; don't print every line twice
    logger.propagate = False

    # Avoid adding duplicate handlers
    if logger.handlers:
        return logger

    logger.addFilter(SingleLineFilter())

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(KeeperFormatter())
    logger.addHandler(console_handler)

    # Optional file handler
    if log_file:
        try:
            log_dir = os.path.dirname(log_file)
            if log_dir and not os.path.exists(log_dir):
                os.makedirs(log_dir, exist_ok=True)

            file_handler = RotatingFileHandler(log_file, maxBytes=max_bytes, backupCount=backup_count,
                                               encoding="utf-8")
            file_handler.setLevel(level)
            file_handler.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            ))
            logger.addHandler(file_handler)
        except OSError as e:
            logger.warning(f"File logging disabled ({log_file}): {e}")

    return logger


# Get project root directory (parent of src/)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# LOG_FILE overrides the path; an empty value turns file logging off (stdout only)
_LOG_FILE = os.environ.get("LOG_FILE", os.path.join(_PROJECT_ROOT, "logs", "keeper_zoom.log")) or None

_LOG_LEVEL = getattr(logging, os.environ.get("LOG_LEVEL", "DEBUG").upper(), logging.DEBUG)

# Initialize the default logger with file logging
logger = setup_logger(
    level=_LOG_LEVEL, log_file=_LOG_FILE,
    max_bytes=_env_int("LOG_MAX_BYTES", DEFAULT_LOG_MAX_BYTES),
    backup_count=_env_int("LOG_BACKUP_COUNT", DEFAULT_LOG_BACKUP_COUNT),
)


def get_logger(name: str = "keeper") -> logging.Logger:
    """Get a logger instance by name."""
    return logging.getLogger(name)
