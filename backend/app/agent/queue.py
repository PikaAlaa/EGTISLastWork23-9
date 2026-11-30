"""Windows agent bounded offline queue (design windows-agent-lan-v1 §4.3, §10 step 6, failure rows F4, F6, F7).

When the LAN server cannot be reached, already-sanitised `agent-batch-v1` payloads wait here in a local SQLite
file (`%LOCALAPPDATA%\\ETIS-Agent\\queue.db`). Nothing else is ever stored: no raw log, event, file path or value.

What goes in is checked first, by the same code the server uses: the body must parse as an `agent-batch-v1`
(`agent_schemas.parse_request`), every Finding must pass `agent_privacy.check_finding`, and all Findings must name
the same endpoint device. A payload that fails is refused and nothing is written.

Limits (all configurable on the constructor, defaults from the design): 10 MB of payload, 100 batches, 5,000
Findings, 14 days. Per batch the wire limits already apply (100 Findings, 512 KB).

Overflow keeps the most important evidence. To make room for a new batch the queue evicts, in this order:
1. batches whose severity is strictly lower than the new batch, lowest severity first, oldest first;
2. if still full, the oldest batch of the same severity.
If nothing is allowed to go (the queue is full of higher-severity batches) the new batch is dropped instead.
Every batch dropped for room is counted in the persistent `queue_overflow_*` counters, which `status()` returns
for the next batch's `coverage.queue_status`, so a gap in the data is visible and never silent.

Decisions the design leaves open (recorded here and in the PR):
- Evictions of lower-severity batches are counted as overflow drops too (failure row F4 lists the counters with
  the eviction, not only with the equal-severity case).
- The overflow counters are cumulative; only `reset_counters()` (an explicit call) zeroes them.
- A new batch that is lower in severity than everything already queued is dropped, not stored, and counted.

Only fixed reason codes are kept in `last_error` and in the diagnostics table, never a message or a payload.
"""
from __future__ import annotations

import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from app.core.findings import severity_rank
from app.services.agent_privacy import check_finding
from app.services.agent_schemas import (AgentBatchRequest, AgentRequestError, QueueStatus, parse_request)

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
MAX_BYTES_CEILING = 25 * 1024 * 1024
DEFAULT_MAX_BATCHES = 100
DEFAULT_MAX_FINDINGS = 5_000
DEFAULT_MAX_AGE = timedelta(days=14)
MAX_DIAGNOSTICS = 50
CODE = re.compile(r'^[a-z0-9][a-z0-9_.:-]{0,99}$')
UNKNOWN_CODE = 'unknown_error'
HEALTH_CORRUPT = 'local_state_corrupt'

STORED = 'stored'
DUPLICATE = 'duplicate'
DROPPED = 'dropped_overflow'

SCHEMA = '''
CREATE TABLE IF NOT EXISTS queued_batches (
    batch_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, max_severity TEXT NOT NULL,
    finding_count INTEGER NOT NULL, payload_bytes INTEGER NOT NULL, payload_json TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT);
CREATE INDEX IF NOT EXISTS queued_batches_fifo ON queued_batches (created_at);
CREATE TABLE IF NOT EXISTS queue_counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS queue_diagnostics (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, event TEXT NOT NULL, code TEXT NOT NULL);
'''
COUNTERS = ('queue_overflow_batches_dropped', 'queue_overflow_findings_dropped', 'queue_expired_findings_count',
            'local_rejected_batches_count')


class QueueError(ValueError):
    """A fixed reason code; never carries payload content."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class QueuedBatch:
    batch_id: str
    created_at: str
    max_severity: str
    finding_count: int
    payload: bytes
    attempts: int
    last_error: str | None


@dataclass(frozen=True)
class EnqueueResult:
    outcome: str            # stored | duplicate | dropped_overflow
    evicted_batches: int = 0
    evicted_findings: int = 0


def default_queue_path(environ=os.environ) -> Path:
    """`%LOCALAPPDATA%\\ETIS-Agent\\queue.db`; off Windows a per-user data folder (used by tests and development)."""
    local = environ.get('LOCALAPPDATA')
    base = Path(local) if local else Path(environ.get('XDG_DATA_HOME') or Path.home() / '.local' / 'share')
    return base / 'ETIS-Agent' / 'queue.db'


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _code(value) -> str:
    return value if isinstance(value, str) and CODE.fullmatch(value) else UNKNOWN_CODE


def batch_max_severity(request: AgentBatchRequest) -> str:
    """The highest Finding severity in the batch; a batch with no Findings (a heartbeat) counts as `info`."""
    if not request.findings:
        return 'info'
    return max((f.severity for f in request.findings), key=severity_rank)


class AgentQueue:
    """The local queue. One instance per agent run; it opens the file at once and recovers from corruption."""

    def __init__(self, path, *, max_bytes: int = DEFAULT_MAX_BYTES, max_batches: int = DEFAULT_MAX_BATCHES,
                 max_findings: int = DEFAULT_MAX_FINDINGS, max_age: timedelta = DEFAULT_MAX_AGE,
                 clock: Callable[[], datetime] | None = None):
        if not 0 < max_bytes <= MAX_BYTES_CEILING or max_batches < 1 or max_findings < 1:
            raise QueueError('invalid_limits')
        self.path = Path(path)
        self.max_bytes, self.max_batches, self.max_findings, self.max_age = max_bytes, max_batches, max_findings, max_age
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.recovered_from_corruption = False
        self._db = self._open()

    def __repr__(self) -> str:
        return 'AgentQueue()'

    # ------------------------------------------------------------ opening and recovery

    def _prepare_folder(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != 'nt':
            os.chmod(self.path.parent, 0o700)    # on Windows the %LOCALAPPDATA% profile ACL applies (design §12 S4)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, isolation_level=None)
        try:
            db.execute('PRAGMA secure_delete = ON')   # deleted payloads are overwritten, not left in free pages
            if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise sqlite3.DatabaseError('integrity_check_failed')
            db.executescript(SCHEMA)
            for name in COUNTERS:
                db.execute('INSERT OR IGNORE INTO queue_counters (name, value) VALUES (?, 0)', (name,))
        except BaseException:
            # Close on every failure: Windows will not rename a file that is still open (WinError 32),
            # and the corrupt-file recovery in `_open` has to move it.
            db.close()
            raise
        return db

    def _open(self) -> sqlite3.Connection:
        self._prepare_folder()
        try:
            db = self._connect()
        except sqlite3.DatabaseError:
            # Failure row F7: keep the unreadable file user-only, set it aside, start clean, say so.
            stamp = self._clock().astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
            self.path.replace(self.path.with_name(f'queue.corrupt.{stamp}.db'))
            self.recovered_from_corruption = True
            db = self._connect()
        if os.name != 'nt':
            os.chmod(self.path, 0o600)
        return db

    def close(self) -> None:
        self._db.close()

    @property
    def health(self) -> list[str]:
        """Fixed codes for `coverage.engines[...].health` style reporting."""
        return [HEALTH_CORRUPT] if self.recovered_from_corruption else []

    # ------------------------------------------------------------ adding

    def enqueue(self, raw: bytes) -> EnqueueResult:
        """Validate and store one `agent-batch-v1` body. Raises `AgentRequestError` (fixed code) and stores nothing
        when the body is not a valid, privacy-clean batch."""
        request = parse_request(AgentBatchRequest, raw)
        devices = {check_finding(finding) for finding in request.findings}
        if len(devices) > 1:
            raise AgentRequestError(422, 'device_ref_conflict')
        severity, count, size = batch_max_severity(request), len(request.findings), len(raw)
        now = self._clock()
        db = self._db
        db.execute('BEGIN IMMEDIATE')
        try:
            self._expire(now)
            if db.execute('SELECT 1 FROM queued_batches WHERE batch_id = ?', (request.batch_id,)).fetchone():
                db.execute('COMMIT')
                return EnqueueResult(DUPLICATE)
            evicted_batches = evicted_findings = 0
            while self._over(count, size):
                victim = self._victim(severity)
                if victim is None:
                    self._add('queue_overflow_batches_dropped', 1)    # the new batch itself is dropped
                    self._add('queue_overflow_findings_dropped', count)
                    db.execute('COMMIT')
                    return EnqueueResult(DROPPED, evicted_batches, evicted_findings)
                batch_id, victim_findings = victim
                db.execute('DELETE FROM queued_batches WHERE batch_id = ?', (batch_id,))
                self._add('queue_overflow_batches_dropped', 1)
                self._add('queue_overflow_findings_dropped', victim_findings)
                evicted_batches += 1
                evicted_findings += victim_findings
            db.execute('INSERT INTO queued_batches (batch_id, created_at, max_severity, finding_count, payload_bytes,'
                       ' payload_json) VALUES (?, ?, ?, ?, ?, ?)',
                       (request.batch_id, _iso(now), severity, count, size, raw.decode('utf-8')))
            db.execute('COMMIT')
        except BaseException:
            db.execute('ROLLBACK')
            raise
        return EnqueueResult(STORED, evicted_batches, evicted_findings)

    def _totals(self) -> tuple[int, int, int]:
        row = self._db.execute('SELECT COUNT(*), COALESCE(SUM(finding_count), 0), COALESCE(SUM(payload_bytes), 0)'
                               ' FROM queued_batches').fetchone()
        return row[0], row[1], row[2]

    def _over(self, new_findings: int, new_bytes: int) -> bool:
        batches, findings, size = self._totals()
        return (batches + 1 > self.max_batches or findings + new_findings > self.max_findings
                or size + new_bytes > self.max_bytes)

    def _victim(self, new_severity: str):
        """Lowest severity strictly below the new batch, oldest first; else the oldest of the same severity."""
        rows = self._db.execute('SELECT batch_id, max_severity, finding_count FROM queued_batches'
                                ' ORDER BY created_at, rowid').fetchall()
        rank = severity_rank(new_severity)
        lower = [r for r in rows if severity_rank(r[1]) < rank]
        if lower:
            best = min(severity_rank(r[1]) for r in lower)
            chosen = next(r for r in lower if severity_rank(r[1]) == best)
            return chosen[0], chosen[2]
        same = next((r for r in rows if severity_rank(r[1]) == rank), None)
        return (same[0], same[2]) if same else None

    # ------------------------------------------------------------ expiry

    def _expire(self, now: datetime) -> None:
        cutoff = _iso(now - self.max_age)
        batches, findings = self._db.execute('SELECT COUNT(*), COALESCE(SUM(finding_count), 0) FROM queued_batches'
                                             ' WHERE created_at < ?', (cutoff,)).fetchone()
        if batches:
            self._db.execute('DELETE FROM queued_batches WHERE created_at < ?', (cutoff,))
            self._add('queue_expired_findings_count', findings)

    def expire(self) -> None:
        """Remove batches older than the maximum age and count their Findings."""
        self._db.execute('BEGIN IMMEDIATE')
        try:
            self._expire(self._clock())
            self._db.execute('COMMIT')
        except BaseException:
            self._db.execute('ROLLBACK')
            raise

    # ------------------------------------------------------------ reading and flushing

    def pending(self, limit: int | None = None) -> list[QueuedBatch]:
        """Queued batches in FIFO order (oldest first), after expiring the old ones."""
        self.expire()
        sql = ('SELECT batch_id, created_at, max_severity, finding_count, payload_json, attempts, last_error'
               ' FROM queued_batches ORDER BY created_at, rowid')
        rows = self._db.execute(sql + (' LIMIT ?' if limit else ''), (limit,) if limit else ()).fetchall()
        return [QueuedBatch(r[0], r[1], r[2], r[3], r[4].encode('utf-8'), r[5], r[6]) for r in rows]

    def acknowledge(self, batch_id: str) -> bool:
        """Delete a batch the server accepted (including `duplicate_batch: true`). True if a row was removed."""
        return self._db.execute('DELETE FROM queued_batches WHERE batch_id = ?', (batch_id,)).rowcount > 0

    def record_failure(self, batch_id: str, code: str) -> None:
        """A retryable failure (unreachable, timeout, TLS, 429, 5xx): count the attempt and keep a reason code."""
        self._db.execute('UPDATE queued_batches SET attempts = attempts + 1, last_error = ? WHERE batch_id = ?',
                         (_code(code), batch_id))

    def reject(self, batch_id: str, code: str = 'batch_rejected_by_server') -> bool:
        """A permanent rejection (400/422/413): remove the batch, count it and log the reason code only."""
        if self._db.execute('DELETE FROM queued_batches WHERE batch_id = ?', (batch_id,)).rowcount == 0:
            return False
        self._add('local_rejected_batches_count', 1)
        self._diagnostic('batch_rejected_by_server', code)
        return True

    def clear(self) -> int:
        """Delete every queued batch (uninstall / clear-queue). Returns how many were removed."""
        return self._db.execute('DELETE FROM queued_batches').rowcount

    # ------------------------------------------------------------ status and counters

    def status(self) -> QueueStatus:
        """The values for the next batch's `coverage.queue_status`."""
        batches, findings, _ = self._totals()
        counters = dict(self._db.execute('SELECT name, value FROM queue_counters').fetchall())
        return QueueStatus(queued_batches=batches, queued_findings=findings, **{n: counters[n] for n in COUNTERS})

    def reset_counters(self) -> None:
        self._db.execute('UPDATE queue_counters SET value = 0')

    def diagnostics(self) -> list[dict]:
        rows = self._db.execute('SELECT at, event, code FROM queue_diagnostics ORDER BY id').fetchall()
        return [{'at': r[0], 'event': r[1], 'code': r[2]} for r in rows]

    def _add(self, name: str, amount: int) -> None:
        if amount:
            self._db.execute('UPDATE queue_counters SET value = value + ? WHERE name = ?', (amount, name))

    def _diagnostic(self, event: str, code: str) -> None:
        self._db.execute('INSERT INTO queue_diagnostics (at, event, code) VALUES (?, ?, ?)',
                         (_iso(self._clock()), _code(event), _code(code)))
        self._db.execute('DELETE FROM queue_diagnostics WHERE id <= (SELECT MAX(id) FROM queue_diagnostics) - ?',
                         (MAX_DIAGNOSTICS,))


__all__ = ['AgentQueue', 'EnqueueResult', 'QueueError', 'QueuedBatch', 'default_queue_path', 'batch_max_severity',
           'STORED', 'DUPLICATE', 'DROPPED', 'HEALTH_CORRUPT']