"""HTTP 429 (Too Many Requests) from Commander Service Mode and Zoom, and log file rotation."""

import logging

import pytest

from src.commander_errors import COMMANDER_RATE_LIMITED, KEEPER_THROTTLED
from src.config import KeeperConfig, ZoomConfig
from src.keeper_client import KeeperClient
from src.logger import setup_logger
from src.models import PermissionLevel, RequestStatus
from src.zoom_client import ZoomClient

from conftest import UID, card_text, choose, click, slash


class Response:
    def __init__(self, status, data=None, headers=None):
        self.status_code = status
        self._data = data if data is not None else {}
        self.headers = headers or {}
        self.text = str(self._data)

    def json(self):
        return self._data


class ScriptedCommander:
    """Answers submits and result polls from two scripts of responses (the last one repeats)."""

    def __init__(self, submits, results):
        self.submits, self.results = list(submits), list(results)
        self.posts, self.gets = 0, 0
        self.headers = {}

    def post(self, url, json=None, timeout=None):
        self.posts += 1
        return self.submits.pop(0) if len(self.submits) > 1 else self.submits[0]

    def get(self, url, timeout=None):
        self.gets += 1
        return self.results.pop(0) if len(self.results) > 1 else self.results[0]


ACCEPTED = Response(202, {"request_id": "r1"})
DONE = Response(200, {"status": "success", "message": ["ok"]})
SERVICE_LIMIT = Response(429, {"status": "error", "error": "Service rate limit exceeded: 60 per 1 minute",
                               "result_code": "rate_limited"}, {"Retry-After": "3"})
KEEPER_THROTTLE = Response(429, {"status": "error", "error": "Too Many Requests", "result_code": "throttled"})


@pytest.fixture
def sleeps(monkeypatch):
    waits = []
    monkeypatch.setattr("src.keeper_client.time.sleep", lambda s: waits.append(s))
    monkeypatch.setattr("src.zoom_client.time.sleep", lambda s: waits.append(s))
    return waits


def _client(commander):
    kc = KeeperClient(KeeperConfig(service_url="http://x/api/v2", api_key="k"), fetch_server_domain=False)
    kc.session = commander
    return kc


def test_submit_429_is_retried_after_retry_after(sleeps):
    commander = ScriptedCommander([SERVICE_LIMIT, ACCEPTED], [DONE])
    result, err = _client(commander)._submit_and_poll("server")
    assert err is None and result["status"] == "success"
    assert commander.posts == 2 and sleeps[0] == 3.0


def test_submit_429_gives_up_with_clear_error(sleeps):
    commander = ScriptedCommander([Response(429)], [DONE])
    result, err = _client(commander)._submit_and_poll("server")
    assert result is None and err["error_code"] == COMMANDER_RATE_LIMITED
    assert "too many requests" in err["error"].lower() and "KEEPER_RATE_LIMIT" in err["error"]
    assert commander.posts == 1 + KeeperClient.RATE_LIMIT_RETRIES
    assert sleeps == [2.0, 4.0]  # no Retry-After: 2 s, then 4 s


def test_retry_wait_is_capped(sleeps):
    commander = ScriptedCommander([Response(429, headers={"Retry-After": "3600"}), ACCEPTED], [DONE])
    _client(commander)._submit_and_poll("server")
    assert sleeps[0] == KeeperClient.MAX_RETRY_WAIT


def test_result_polling_waits_on_service_limit(sleeps):
    commander = ScriptedCommander([ACCEPTED], [SERVICE_LIMIT, DONE])
    result, err = _client(commander)._submit_and_poll("server", max_wait=30)
    assert err is None and result["status"] == "success"
    assert sleeps[0] == 3.0 and commander.gets == 2


def test_keeper_throttling_returns_retryable_error(sleeps):
    commander = ScriptedCommander([ACCEPTED], [KEEPER_THROTTLE])
    result, err = _client(commander)._submit_and_poll("share-record x", max_wait=30)
    assert result is None and err["error_code"] == KEEPER_THROTTLED
    assert "throttling" in err["error"]
    assert commander.gets == 1  # not polled again


def test_search_reports_rate_limit(sleeps):
    kc = _client(ScriptedCommander([Response(429)], [DONE]))
    records, error = kc.search_records("prod")
    assert records == [] and error["error_code"] == COMMANDER_RATE_LIMITED


def test_rate_limited_grant_keeps_request_open(env):
    env.keeper.grant_result = {"success": False, "error_code": COMMANDER_RATE_LIMITED,
                               "error": "Commander Service Mode is receiving too many requests (HTTP 429)."}
    env.post(slash(f"request-record {UID} need it"))
    _, card, _ = env.zoom.sent[0]
    aid = card_text(card).split("deny|", 1)[1].split("|", 1)[0]
    env.post(choose(f"perm|{aid}|{PermissionLevel.VIEW_ONLY.value}"))
    env.post(click(f"approve|{aid}|"))
    request = env.store.get(aid)
    assert request.status == RequestStatus.PENDING and "too many requests" in request.banner


def test_zoom_429_is_retried_once(tmp_path, sleeps):
    class Session:
        def __init__(self):
            self.responses = [Response(429, headers={"Retry-After": "2"}), Response(201, {"message_id": "m1"})]
            self.requests = 0

        def post(self, url, params=None, headers=None, timeout=None):
            return Response(200, {"access_token": "bot", "expires_in": 3600})

        def request(self, method, url, headers=None, json=None, timeout=None):
            self.requests += 1
            return self.responses.pop(0)

    zc = ZoomClient(ZoomConfig("cid", "secret", "bot@xmpp.zoom.us", "tok", "c@conference.xmpp.zoom.us"),
                    str(tmp_path))
    zc.session = Session()
    assert zc.send_message("c@conference.xmpp.zoom.us", {"head": {"text": "x"}}, "u@xmpp.zoom.us", "a") == "m1"
    assert zc.session.requests == 2 and sleeps == [2.0]


# ----------------------------------------------------------------------
# Logging
# ----------------------------------------------------------------------

def test_log_file_is_rotated(tmp_path):
    log_file = tmp_path / "logs" / "app.log"
    log = setup_logger("rotation-test", level=logging.INFO, log_file=str(log_file), max_bytes=200, backup_count=2)
    for i in range(50):
        log.info("message %d %s", i, "x" * 30)
    files = sorted(p.name for p in log_file.parent.iterdir())
    assert files == ["app.log", "app.log.1", "app.log.2"]
    assert all(p.stat().st_size <= 200 for p in log_file.parent.iterdir())


def test_success_messages_use_info_level():
    import src.logger as app_logger
    assert not hasattr(app_logger, "OK_LEVEL") and logging.getLevelName(25) != "OK"
    assert not hasattr(app_logger.logger, "ok")
