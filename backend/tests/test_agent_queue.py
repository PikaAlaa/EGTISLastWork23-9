"""Windows agent offline queue (design windows-agent-lan-v1 §4.3, §10 step 6, failure rows F4, F6, F7).

Everything here is invented: batches come from agent_fixtures.py, device refs are fixed hex strings and no real
log, path or name is used. Time is a fake clock, so no test waits.
"""
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.agent.queue import (DROPPED, DUPLICATE, HEALTH_CORRUPT, STORED, AgentQueue, QueueError, default_queue_path)
from app.services.agent_schemas import AgentBatchRequest, AgentRequestError, QueueStatus, parse_request
from agent_fixtures import (INVENTED_OTHER_DEVICE, batch, body, host_finding, malware_finding, network_finding)

START = datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def tick(self, **delta):
        self.now += timedelta(**delta)


@pytest.fixture
def clock():
    return Clock()


def make(tmp_path, clock, **limits):
    return AgentQueue(tmp_path / 'ETIS-Agent' / 'queue.db', clock=clock, **limits)


def payload(severity='high', count=1, batch_id=None, **extra) -> bytes:
    findings = [malware_finding(severity=severity) for _ in range(count)]
    return body(batch(findings, batch_id=batch_id or str(uuid.uuid4()), **extra))


def ids(queue):
    return [b.batch_id for b in queue.pending()]


def add(queue, clock, severity='high', count=1):
    """Enqueue one batch and move the fake clock on so the order is unambiguous."""
    data = payload(severity, count)
    result = queue.enqueue(data)
    clock.tick(seconds=1)
    return json.loads(data)['batch_id'], result


# ---------------------------------------------------------------- FIFO, idempotence, status

def test_batches_come_back_oldest_first_and_acknowledge_removes_them(tmp_path, clock):
    queue = make(tmp_path, clock)
    first, _ = add(queue, clock)
    second, _ = add(queue, clock, 'low')
    third, _ = add(queue, clock, 'medium')
    assert ids(queue) == [first, second, third]
    assert queue.acknowledge(second) is True
    assert queue.acknowledge(second) is False
    assert ids(queue) == [first, third]
    assert [b.batch_id for b in queue.pending(limit=1)] == [first]


def test_the_stored_payload_is_returned_byte_for_byte(tmp_path, clock):
    queue = make(tmp_path, clock)
    data = payload('medium', count=2)
    queue.enqueue(data)
    (stored,) = queue.pending()
    assert stored.payload == data and stored.max_severity == 'medium' and stored.finding_count == 2
    assert parse_request(AgentBatchRequest, stored.payload).batch_id == stored.batch_id


def test_enqueueing_the_same_batch_twice_keeps_one_copy(tmp_path, clock):
    queue = make(tmp_path, clock)
    data = payload()
    assert queue.enqueue(data).outcome == STORED
    assert queue.enqueue(data).outcome == DUPLICATE
    assert queue.status().queued_batches == 1


def test_a_heartbeat_batch_with_no_findings_is_queued_as_info(tmp_path, clock):
    queue = make(tmp_path, clock)
    queue.enqueue(body(batch([])))
    (stored,) = queue.pending()
    assert stored.max_severity == 'info' and stored.finding_count == 0


def test_status_matches_the_wire_schema_and_can_ride_in_the_next_batch(tmp_path, clock):
    queue = make(tmp_path, clock)
    add(queue, clock, 'high', 3)
    status = queue.status()
    assert isinstance(status, QueueStatus) and status.queued_batches == 1 and status.queued_findings == 3
    carrier = batch([malware_finding()])
    carrier['coverage']['queue_status'] = json.loads(status.model_dump_json())
    assert parse_request(AgentBatchRequest, body(carrier)).coverage.queue_status == status


# ---------------------------------------------------------------- only validated, clean batches go in

@pytest.mark.parametrize('bad, code', [
    (lambda: body(batch([malware_finding(details={'username': 'x'})])), 'disallowed_evidence_field'),
    (lambda: body(batch([network_finding(indicators=[{'type': 'ip', 'value_hash': 'f' * 64, 'value': '192.0.2.1',
                                                      'role': 'remote_endpoint'}])])), 'plaintext_indicator_forbidden'),
    (lambda: body(batch([malware_finding(device='srv:' + 'a' * 32)])), 'ref_prefix_invalid'),
    (lambda: body(batch([malware_finding(), malware_finding(device=INVENTED_OTHER_DEVICE)])), 'device_ref_conflict'),
    (lambda: b'not json', 'invalid_input'),
    (lambda: b'', 'invalid_input'),
    (lambda: body({**batch([]), 'schema_version': 'agent-batch-v0'}), 'invalid_input'),
    (lambda: body(batch([host_finding()] * 101)), 'limit_exceeded'),
])
def test_an_invalid_or_unclean_batch_is_refused_and_nothing_is_stored(tmp_path, clock, bad, code):
    queue = make(tmp_path, clock)
    with pytest.raises(AgentRequestError) as caught:
        queue.enqueue(bad())
    assert caught.value.code == code
    assert queue.status().queued_batches == 0 and queue.pending() == []


# ---------------------------------------------------------------- limits and the severity-preserving overflow rule

def test_the_batch_count_limit_is_enforced(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=3)
    for _ in range(5):
        add(queue, clock)
    assert queue.status().queued_batches == 3


def test_the_finding_count_limit_is_enforced(tmp_path, clock):
    queue = make(tmp_path, clock, max_findings=5)
    for _ in range(4):
        add(queue, clock, count=2)
    assert queue.status().queued_findings <= 5 and queue.status().queued_batches == 2


def test_the_byte_limit_is_enforced(tmp_path, clock):
    size = len(payload())
    queue = make(tmp_path, clock, max_bytes=int(size * 2.5))
    for _ in range(4):
        add(queue, clock)
    assert queue.status().queued_batches == 2


def test_overflow_evicts_the_lowest_severity_first_then_the_oldest(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=4)
    medium, _ = add(queue, clock, 'medium')
    info1, _ = add(queue, clock, 'info')
    low, _ = add(queue, clock, 'low')
    info2, _ = add(queue, clock, 'info')
    high1, result = add(queue, clock, 'high')
    assert result.outcome == STORED and result.evicted_batches == 1
    assert ids(queue) == [medium, low, info2, high1]          # the OLDEST info batch went first
    high2, _ = add(queue, clock, 'high')
    assert ids(queue) == [medium, low, high1, high2]          # then the remaining info
    high3, _ = add(queue, clock, 'high')
    assert ids(queue) == [medium, high1, high2, high3]        # then low
    high4, _ = add(queue, clock, 'high')
    assert ids(queue) == [high1, high2, high3, high4]         # then medium


def test_a_new_batch_never_evicts_a_higher_severity_one(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=2)
    high1, _ = add(queue, clock, 'high')
    critical, _ = add(queue, clock, 'critical')
    _, result = add(queue, clock, 'medium')                    # lower than everything queued
    assert result.outcome == DROPPED
    assert ids(queue) == [high1, critical]
    status = queue.status()
    assert status.queue_overflow_batches_dropped == 1 and status.queue_overflow_findings_dropped == 1


def test_when_full_of_the_same_severity_the_oldest_is_evicted_to_keep_the_newest_evidence(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=3)
    first, _ = add(queue, clock, 'high')
    second, _ = add(queue, clock, 'high')
    third, _ = add(queue, clock, 'high')
    fourth, result = add(queue, clock, 'high')
    assert result.outcome == STORED and result.evicted_batches == 1
    assert ids(queue) == [second, third, fourth] and first not in ids(queue)


def test_a_big_new_batch_can_evict_several_smaller_lower_severity_ones(tmp_path, clock):
    queue = make(tmp_path, clock, max_findings=6)
    for _ in range(3):
        add(queue, clock, 'low', 2)
    big, result = add(queue, clock, 'high', 5)
    assert result.evicted_batches == 3 and result.evicted_findings == 6
    assert ids(queue) == [big]


def test_overflow_counters_count_every_dropped_batch_and_finding_and_survive_a_restart(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=2)
    add(queue, clock, 'low', 2)
    add(queue, clock, 'low', 3)
    add(queue, clock, 'high', 1)                               # evicts the 2-finding low batch
    add(queue, clock, 'high', 4)                               # evicts the 3-finding low batch
    status = queue.status()
    assert status.queue_overflow_batches_dropped == 2 and status.queue_overflow_findings_dropped == 5
    queue.close()
    reopened = make(tmp_path, clock, max_batches=2)
    again = reopened.status()
    assert again.queue_overflow_batches_dropped == 2 and again.queue_overflow_findings_dropped == 5
    reopened.reset_counters()
    assert reopened.status().queue_overflow_batches_dropped == 0


# ---------------------------------------------------------------- expiry (14 days)

def test_batches_older_than_14_days_expire_and_their_findings_are_counted(tmp_path, clock):
    queue = make(tmp_path, clock)
    old, _ = add(queue, clock, 'high', 3)
    clock.tick(days=13)
    fresh, _ = add(queue, clock, 'low', 1)
    assert ids(queue) == [old, fresh]
    clock.tick(days=1, hours=1)                                # the first batch is now over 14 days old
    assert ids(queue) == [fresh]
    assert queue.status().queue_expired_findings_count == 3
    clock.tick(days=14)
    assert queue.pending() == [] and queue.status().queue_expired_findings_count == 4


def test_expiry_also_runs_when_a_new_batch_is_added(tmp_path, clock):
    queue = make(tmp_path, clock, max_batches=1)
    add(queue, clock, 'high', 2)
    clock.tick(days=15)
    newer, result = add(queue, clock, 'low')
    assert result.outcome == STORED and result.evicted_batches == 0       # room came from expiry, not eviction
    assert ids(queue) == [newer] and queue.status().queue_overflow_batches_dropped == 0


# ---------------------------------------------------------------- retries and permanent rejections

def test_a_retryable_failure_counts_the_attempt_and_keeps_only_a_reason_code(tmp_path, clock):
    queue = make(tmp_path, clock)
    batch_id, _ = add(queue, clock)
    queue.record_failure(batch_id, 'tls_pin_mismatch')
    queue.record_failure(batch_id, 'timeout')
    (stored,) = queue.pending()
    assert stored.attempts == 2 and stored.last_error == 'timeout'
    queue.record_failure(batch_id, 'Free text with a C:\\Users\\Invented\\path')   # not a code: never stored
    assert queue.pending()[0].last_error == 'unknown_error'


def test_a_permanent_rejection_removes_the_batch_counts_it_and_logs_the_code_only(tmp_path, clock):
    queue = make(tmp_path, clock)
    batch_id, _ = add(queue, clock)
    other, _ = add(queue, clock)
    assert queue.reject(batch_id, 'invalid_input') is True
    assert queue.reject(batch_id) is False
    assert ids(queue) == [other] and queue.status().local_rejected_batches_count == 1
    (entry,) = queue.diagnostics()
    assert entry['event'] == 'batch_rejected_by_server' and entry['code'] == 'invalid_input'


def test_the_diagnostics_log_keeps_only_the_latest_entries(tmp_path, clock):
    queue = make(tmp_path, clock)
    for _ in range(60):
        batch_id, _ = add(queue, clock)
        queue.reject(batch_id)
    assert len(queue.diagnostics()) == 50 and queue.status().local_rejected_batches_count == 60


def test_clear_removes_every_batch(tmp_path, clock):
    queue = make(tmp_path, clock)
    for _ in range(3):
        add(queue, clock)
    assert queue.clear() == 3 and queue.pending() == []


# ---------------------------------------------------------------- the file itself

def test_the_queue_persists_across_a_restart(tmp_path, clock):
    queue = make(tmp_path, clock)
    batch_id, _ = add(queue, clock)
    queue.close()
    assert ids(make(tmp_path, clock)) == [batch_id]


def test_a_corrupt_queue_file_is_set_aside_and_a_clean_one_started(tmp_path, clock):
    path = tmp_path / 'ETIS-Agent' / 'queue.db'
    path.parent.mkdir()
    path.write_bytes(b'this is not a sqlite database' * 50)
    queue = AgentQueue(path, clock=clock)
    assert queue.recovered_from_corruption is True and queue.health == [HEALTH_CORRUPT]
    assert queue.pending() == [] and queue.status().queued_batches == 0
    set_aside = list(path.parent.glob('queue.corrupt.*.db'))
    assert len(set_aside) == 1 and set_aside[0].read_bytes().startswith(b'this is not')
    add(queue, clock)                                            # the new queue works
    assert queue.status().queued_batches == 1


def test_the_unreadable_connection_is_closed_before_the_file_is_moved(tmp_path, clock, monkeypatch):
    """Windows cannot rename an open file (WinError 32), so the failed connection must be closed first.
    Linux allows it, so this test watches the connections instead of relying on the operating system."""
    opened = []

    class Tracked(sqlite3.Connection):
        closed = False

        def close(self):
            self.closed = True
            super().close()

    real_connect = sqlite3.connect

    def spy(*args, **kwargs):
        connection = real_connect(*args, factory=Tracked, **kwargs)
        opened.append(connection)
        return connection

    monkeypatch.setattr(sqlite3, 'connect', spy)
    path = tmp_path / 'ETIS-Agent' / 'queue.db'
    path.parent.mkdir()
    path.write_bytes(b'this is not a sqlite database' * 50)
    queue = AgentQueue(path, clock=clock)
    assert len(opened) == 2 and opened[0].closed is True and opened[1].closed is False
    assert queue.recovered_from_corruption is True


def test_a_healthy_queue_reports_no_health_codes(tmp_path, clock):
    queue = make(tmp_path, clock)
    assert queue.recovered_from_corruption is False and queue.health == []


def test_acknowledged_payloads_are_overwritten_in_the_file(tmp_path, clock):
    marker = 'queue_marker_reason_8841'
    finding = malware_finding()
    finding['evidence']['reasons'] = [marker]
    queue = make(tmp_path, clock)
    queue.enqueue(body(batch([finding], batch_id='4a1b3c5d-1111-4222-8333-944455556666')))
    assert marker.encode() in (tmp_path / 'ETIS-Agent' / 'queue.db').read_bytes()
    queue.acknowledge('4a1b3c5d-1111-4222-8333-944455556666')
    queue.close()
    assert marker.encode() not in (tmp_path / 'ETIS-Agent' / 'queue.db').read_bytes()


def test_the_database_holds_only_the_batch_table_the_design_names(tmp_path, clock):
    queue = make(tmp_path, clock)
    add(queue, clock)
    queue.close()
    db = sqlite3.connect(tmp_path / 'ETIS-Agent' / 'queue.db')
    columns = [r[1] for r in db.execute('PRAGMA table_info(queued_batches)')]
    assert columns == ['batch_id', 'created_at', 'max_severity', 'finding_count', 'payload_bytes', 'payload_json',
                       'attempts', 'last_error']
    db.close()


def test_invalid_limits_are_refused(tmp_path, clock):
    for limits in ({'max_bytes': 0}, {'max_bytes': 26 * 1024 * 1024}, {'max_batches': 0}, {'max_findings': 0}):
        with pytest.raises(QueueError):
            make(tmp_path, clock, **limits)


def test_default_path_uses_localappdata_when_set(tmp_path):
    path = default_queue_path({'LOCALAPPDATA': str(tmp_path)})
    assert path == tmp_path / 'ETIS-Agent' / 'queue.db'