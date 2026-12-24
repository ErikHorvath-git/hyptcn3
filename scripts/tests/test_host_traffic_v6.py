"""Protocol v6 layer V0 in scripts/host_traffic.py: the retries after a 5xx (retry_rule, UserClient.request)."""
import io
import urllib.error

import pytest

from scripts import host_traffic as ht
from scripts.tests.test_host_traffic_v5 import OneRequest


class Records(OneRequest):
    def __init__(self):
        self.records = []

    def end(self, start, record):
        self.records.append(record)


class Response:
    status, headers = 200, {"Content-Type": "text/plain"}

    def read(self, *_):
        return b"ok"

    def close(self):
        pass


def opener(statuses):
    """An opener that answers the statuses in turn (200 a response, any other an HTTPError)."""
    calls = []

    def open_(req, timeout):
        status = statuses[len(calls)]
        calls.append((req.get_header("X-request-id"), status))
        if status == 200:
            return Response()
        raise urllib.error.HTTPError(req.full_url, status, "x", {}, io.BytesIO(b""))
    return open_, calls


STEP = ht.Step("catalog", "GET", "/api/catalog", None, "/api/catalog", None, None, "")


def send(statuses, retry, step=STEP):
    recorder, (open_, calls), slept = Records(), opener(statuses), []
    reply = ht.UserClient("http://x", ht.SessionMetrics(0.0, "t0"), recorder, opener=open_, retry=retry,
                          sleep=slept.append).request(0, 7, step)
    return reply, recorder.records, calls, slept


def test_a_5xx_is_sent_again_after_its_back_off_until_it_succeeds():
    reply, records, calls, slept = send([503, 502, 200], (3, (0.5, 1.0, 2.0)))
    assert reply.status == 200 and slept == [0.5, 1.0]
    assert [c[0] for c in calls] == ["r-u0-0007", "r-u0-0007-r1", "r-u0-0007-r2"]
    assert [r.get("retry") for r in records] == [None, 1, 2] and [r["status"] for r in records] == [503, 502, 200]


def test_the_retries_stop_at_max_and_a_4xx_is_never_retried():
    reply, records, calls, _ = send([503, 503, 503, 503, 200], (3, (0, 0, 0)))
    assert reply.status == 503 and len(calls) == 4
    reply, records, calls, _ = send([404], (3, (0, 0, 0)))
    assert reply.status == 404 and len(calls) == 1


def test_v5_has_no_retry_and_an_intended_5xx_is_not_retried():
    reply, records, calls, _ = send([503, 200], None)
    assert reply.status == 503 and len(calls) == 1
    intended = STEP._replace(intended_status=503)
    reply, records, calls, _ = send([503, 200], (3, (0, 0, 0)), intended)
    assert len(calls) == 1


@pytest.mark.parametrize("doc, expected", [
    ({}, None), ({"v6": {"V0": {}}}, None),
    ({"v6": {"V0": {"retry_5xx": {"max": 3, "backoff_s": [0.5, 1, 2]}}}}, (3, (0.5, 1.0, 2.0)))])
def test_the_rule_comes_from_the_protocols_v6_section(doc, expected):
    assert ht.retry_rule(doc) == expected


def test_an_invalid_rule_is_refused():
    with pytest.raises(ValueError, match="invalid v6.V0.retry_5xx"):
        ht.retry_rule({"v6": {"V0": {"retry_5xx": {"max": 3, "backoff_s": [1]}}}})
