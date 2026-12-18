"""Windows agent local state (design windows-agent-lan-v1 §4.1 step 4, §4.6, §12 S3 and S4).

Everything is invented. The DPAPI tests run only on Windows: they are the check for design item S3 and should be run
once on the owner's PC. The folder-permission command is checked here without running it (S4 stays "to verify").
"""
import base64
import json
import os
from pathlib import Path

import pytest

from app.agent.state import (MARKER_NAME, AgentState, DpapiProtector, FilePermissionProtector, StateError, acl_command,
                             default_state_dir, new_key_hex, restrict_to_current_user)

PIN = 'ab' * 32
KEY = 'cd' * 32
CONFIG = {'status': 'paired', 'server_url': 'https://192.168.1.50:8443', 'primary_cert_sha256': PIN,
          'next_cert_sha256': None, 'device_id': 7}
windows_only = pytest.mark.skipif(os.name != 'nt', reason='Windows DPAPI')


class ReversibleProtector:
    """A test double that scrambles the data, so a test can prove only protected bytes reach the disk."""
    name = 'test_double'

    def protect(self, data):
        return base64.b64encode(data[::-1])

    def unprotect(self, blob):
        try:
            return base64.b64decode(blob, validate=True)[::-1]
        except ValueError:
            raise StateError('dpapi_failed') from None


def make(tmp_path, **kwargs):
    return AgentState(tmp_path / 'ETIS-Agent', protector=kwargs.pop('protector', ReversibleProtector()),
                      restrict=kwargs.pop('restrict', lambda _p: True), **kwargs)


def test_secrets_are_stored_only_in_protected_form_and_read_back(tmp_path):
    state = make(tmp_path)
    state.save_secrets(agent_token='invented-agent-token-123', host_key=KEY, malware_key=new_key_hex())
    raw = state.secrets_path.read_bytes()
    assert b'invented-agent-token-123' not in raw and KEY.encode() not in raw
    loaded = state.load_secrets()
    assert loaded['agent_token'] == 'invented-agent-token-123' and loaded['host_pseudonym_key'] == KEY


def test_config_round_trips_and_holds_no_secret(tmp_path):
    state = make(tmp_path)
    state.save_config(CONFIG)
    assert state.load_config()['device_id'] == 7
    text = state.config_path.read_text(encoding='utf-8')
    assert 'token' not in text and KEY not in text


def test_a_missing_config_or_secrets_file_means_not_paired(tmp_path):
    state = make(tmp_path)
    for read in (state.load_config, state.load_secrets):
        with pytest.raises(StateError) as caught:
            read()
        assert caught.value.code == 'not_paired'
    assert state.is_paired() is False


@pytest.mark.parametrize('content', [b'', b'not json', b'[]', b'{"schema":"other"}',
                                     json.dumps({'schema': 'agent-config-v1', 'status': 'weird',
                                                 'primary_cert_sha256': PIN}).encode(),
                                     json.dumps({'schema': 'agent-config-v1', 'status': 'paired',
                                                 'primary_cert_sha256': 'short'}).encode()])
def test_a_corrupt_config_is_a_fixed_error(tmp_path, content):
    state = make(tmp_path)
    state.ensure()
    state.config_path.write_bytes(content)
    with pytest.raises(StateError) as caught:
        state.load_config()
    assert caught.value.code == 'local_state_corrupt'


@pytest.mark.parametrize('blob', [b'', b'garbage', base64.b64encode(b'{"agent_token":"x"}'[::-1])])
def test_unreadable_or_incomplete_secrets_mean_re_pair(tmp_path, blob):
    state = make(tmp_path)
    state.ensure()
    state.secrets_path.write_bytes(blob)
    with pytest.raises(StateError) as caught:
        state.load_secrets()
    assert caught.value.code == 're_pair_required'


def test_invalid_secrets_are_refused_before_anything_is_written(tmp_path):
    state = make(tmp_path)
    for bad in ({'agent_token': '', 'host_key': KEY, 'malware_key': KEY},
                {'agent_token': 't', 'host_key': 'short', 'malware_key': KEY},
                {'agent_token': 't', 'host_key': KEY, 'malware_key': 'XYZ'}):
        with pytest.raises(StateError):
            state.save_secrets(**bad)
    assert not state.secrets_path.exists()


def test_mark_revoked_keeps_everything_else(tmp_path):
    state = make(tmp_path)
    state.save_config(CONFIG)
    state.mark_revoked()
    config = state.load_config()
    assert config['status'] == 'revoked' and config['device_id'] == 7


def test_writes_leave_no_temporary_files_behind(tmp_path):
    state = make(tmp_path)
    state.save_config(CONFIG)
    state.save_secrets(agent_token='t', host_key=KEY, malware_key=KEY)
    names = sorted(p.name for p in state.directory.iterdir())
    assert names == sorted([MARKER_NAME, 'config.json', 'secrets.bin'])


@pytest.mark.skipif(os.name == 'nt', reason='POSIX permissions')
def test_on_posix_the_folder_and_secret_file_are_owner_only(tmp_path):
    state = AgentState(tmp_path / 'ETIS-Agent', protector=FilePermissionProtector())
    state.save_secrets(agent_token='t', host_key=KEY, malware_key=KEY)
    assert state.directory.stat().st_mode & 0o777 == 0o700
    assert state.secrets_path.stat().st_mode & 0o777 == 0o600
    assert state.acl_restricted is True


def test_the_windows_acl_command_removes_inheritance_and_grants_only_the_current_user():
    command = acl_command(Path('C:/Users/Invented User/AppData/Local/ETIS-Agent'), 'Invented User')
    assert command[0] == 'icacls' and '/inheritance:r' in command and '/grant:r' in command
    assert command[-1] == 'Invented User:(OI)(CI)F' and 'Everyone' not in ' '.join(command)


def test_restrict_runs_icacls_on_windows_and_reports_failure_without_raising(tmp_path):
    calls = []

    class Result:
        def __init__(self, code):
            self.returncode = code

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return Result(0 if len(calls) == 1 else 5)

    assert restrict_to_current_user(tmp_path, run=run, environ={'USERNAME': 'invented'}, windows=True) is True
    assert calls[0][0][0] == 'icacls' and calls[0][1]['check'] is False and calls[0][1]['timeout'] == 15
    assert restrict_to_current_user(tmp_path, run=run, environ={'USERNAME': 'invented'}, windows=True) is False
    assert restrict_to_current_user(tmp_path, run=run, environ={}, windows=True) is False

    def boom(*a, **k):
        raise OSError('icacls missing')
    assert restrict_to_current_user(tmp_path, run=boom, environ={'USERNAME': 'invented'}, windows=True) is False


def test_the_default_runner_is_looked_up_when_called_so_it_can_be_replaced(tmp_path, monkeypatch):
    """Regression: `run=subprocess.run` as a default argument was fixed at import time, so a replacement (or any
    later change) of `subprocess.run` was ignored."""
    import subprocess
    calls = []

    class Result:
        returncode = 0

    monkeypatch.setattr(subprocess, 'run', lambda command, **kwargs: calls.append(command) or Result())
    assert restrict_to_current_user(tmp_path, environ={'USERNAME': 'invented'}, windows=True) is True
    assert calls and calls[0][0] == 'icacls'


@windows_only
def test_real_icacls_leaves_only_the_current_user_on_the_folder(tmp_path):
    """Design §12 S4, the real check: run the real `icacls` on a temp folder and read the result back."""
    import subprocess
    folder = tmp_path / 'acl-check'
    folder.mkdir()
    assert restrict_to_current_user(folder) is True
    listing = subprocess.run(['icacls', str(folder)], capture_output=True, text=True, check=True).stdout
    user = os.environ['USERNAME'].lower()
    assert user in listing.lower(), listing
    for broad in ('everyone', 'authenticated users', 'builtin\\users'):
        assert broad not in listing.lower(), listing
    state = AgentState(tmp_path / 'ETIS-Agent')
    state.save_secrets(agent_token='invented-token-1', host_key=KEY, malware_key=KEY)
    assert state.acl_restricted is True and state.load_secrets()['agent_token'] == 'invented-token-1'


def test_ensure_records_whether_the_folder_could_be_restricted(tmp_path):
    state = make(tmp_path, restrict=lambda _p: False)
    state.ensure()
    assert state.acl_restricted is False and (state.directory / MARKER_NAME).exists()


# ---------------------------------------------------------------- uninstall guard

def test_wipe_deletes_only_the_agent_folder(tmp_path):
    state = make(tmp_path)
    state.save_config(CONFIG)
    sibling = tmp_path / 'ETIS-Agent-backup'
    sibling.mkdir()
    (sibling / 'keep.txt').write_text('keep')
    outside = tmp_path / 'other.txt'
    outside.write_text('keep')
    assert state.wipe() is True
    assert not state.directory.exists() and (sibling / 'keep.txt').exists() and outside.exists()
    assert state.wipe() is False


def test_wipe_refuses_a_folder_that_is_not_ours(tmp_path):
    wrong_name = AgentState(tmp_path / 'Documents', protector=ReversibleProtector(), restrict=lambda _p: True)
    wrong_name.ensure()
    (wrong_name.directory / 'important.docx').write_text('mine')
    with pytest.raises(StateError) as caught:
        wrong_name.wipe()
    assert caught.value.code == 'state_dir_not_agent_owned' and (wrong_name.directory / 'important.docx').exists()

    no_marker = tmp_path / 'other' / 'ETIS-Agent'
    no_marker.mkdir(parents=True)
    (no_marker / 'data.txt').write_text('mine')
    with pytest.raises(StateError):
        AgentState(no_marker, protector=ReversibleProtector()).wipe()
    assert (no_marker / 'data.txt').exists()


def test_wipe_refuses_a_marker_with_other_content(tmp_path):
    state = make(tmp_path)
    state.ensure()
    (state.directory / MARKER_NAME).write_text('something else')
    with pytest.raises(StateError):
        state.wipe()
    assert state.directory.exists()


@pytest.mark.skipif(os.name == 'nt', reason='symlinks need privileges on Windows')
def test_wipe_does_not_follow_a_symlink(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    (real / 'file.txt').write_text('keep')
    link = tmp_path / 'ETIS-Agent'
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(StateError):
        AgentState(link, protector=ReversibleProtector()).wipe()
    assert (real / 'file.txt').exists()


def test_the_default_folder_is_under_localappdata():
    assert default_state_dir({'LOCALAPPDATA': 'C:/Invented/Local'}) == Path('C:/Invented/Local/ETIS-Agent')


# ---------------------------------------------------------------- DPAPI (Windows only: design §12 S3)

def test_dpapi_is_refused_off_windows():
    if os.name == 'nt':
        pytest.skip('this check is for non-Windows systems')
    with pytest.raises(StateError) as caught:
        DpapiProtector()
    assert caught.value.code == 'dpapi_unavailable'


@windows_only
def test_dpapi_round_trip_hides_the_plain_text():
    protector = DpapiProtector()
    plain = b'{"agent_token":"invented-token-4417"}'
    blob = protector.protect(plain)
    assert blob != plain and b'invented-token-4417' not in blob
    assert protector.unprotect(blob) == plain


@windows_only
def test_dpapi_refuses_a_tampered_blob():
    protector = DpapiProtector()
    blob = bytearray(protector.protect(b'invented secret'))
    blob[len(blob) // 2] ^= 0xFF
    with pytest.raises(StateError) as caught:
        protector.unprotect(bytes(blob))
    assert caught.value.code == 'dpapi_failed'


@windows_only
def test_dpapi_state_end_to_end(tmp_path):
    state = AgentState(tmp_path / 'ETIS-Agent')
    state.save_secrets(agent_token='invented-token-9921', host_key=KEY, malware_key=KEY)
    assert b'invented-token-9921' not in state.secrets_path.read_bytes()
    assert state.load_secrets()['agent_token'] == 'invented-token-9921'
    assert state.protector.name == 'dpapi'