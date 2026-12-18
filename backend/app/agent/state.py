"""Windows agent local state: config, protected secrets, folder permissions and uninstall (design §4.1 step 4, §4.6).

Everything lives under one folder, `%LOCALAPPDATA%\\ETIS-Agent\\`:

- `config.json`: not secret. Server address, certificate pins, device id, pairing state, notice version.
- `secrets.bin`: the agent token, `ETIS_HOST_PSEUDONYM_KEY` and `ETIS_MALWARE_PSEUDONYM_KEY`, protected with
  Windows DPAPI (`CryptProtectData`, UI forbidden). DPAPI protects against other Windows users and against reading
  the disk offline. It does NOT protect against malware running as the same user (design §3 A5, §12 S3).
- `queue.db`: the offline queue (see `queue.py`).

Rules this module keeps:
- On Windows there is no fallback to plain text. If DPAPI is not available or fails, saving secrets fails with a
  fixed code. The unprotected file-permission store exists only for development on other systems.
- The folder is restricted to the current user. On Windows this runs `icacls` (design §12 S4, to verify); elsewhere
  `chmod 700`. Failure to restrict is reported by `status`, never hidden.
- `wipe` (uninstall) deletes only a folder named `ETIS-Agent` that holds this agent's marker file. It refuses
  anything else, so a wrong `--state-dir` can never delete another folder.
- Errors carry fixed codes only; no path, secret or message is put in an error.
"""
from __future__ import annotations

import json
import os
import re
import secrets as token_source
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.agent.queue import default_queue_path

STATE_DIR_NAME = 'ETIS-Agent'
MARKER_NAME = '.etis-agent-state'
MARKER_TEXT = 'etis-agent-state-v1\n'
CONFIG_NAME = 'config.json'
SECRETS_NAME = 'secrets.bin'
CONFIG_SCHEMA = 'agent-config-v1'
PIN = re.compile(r'^[0-9a-f]{64}$')
HEX_KEY = re.compile(r'^[0-9a-f]{64}$')
STATUSES = ('paired', 'revoked')

NOT_PAIRED = 'not_paired'
RE_PAIR_REQUIRED = 're_pair_required'
LOCAL_STATE_CORRUPT = 'local_state_corrupt'
STATE_DIR_NOT_AGENT_OWNED = 'state_dir_not_agent_owned'
DPAPI_UNAVAILABLE = 'dpapi_unavailable'
DPAPI_FAILED = 'dpapi_failed'


class StateError(Exception):
    """A fixed reason code; never carries a path, a secret or a message."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

    def __repr__(self) -> str:
        return f'StateError({self.code!r})'


def default_state_dir(environ=os.environ) -> Path:
    return default_queue_path(environ).parent


# ---------------------------------------------------------------- secret protection

class DpapiProtector:
    """Windows DPAPI for the current user, UI forbidden, with a fixed application entropy."""

    name = 'dpapi'
    ENTROPY = b'ETIS-Agent-secrets-v1'
    UI_FORBIDDEN = 0x1

    def __init__(self):
        if os.name != 'nt':
            raise StateError(DPAPI_UNAVAILABLE)

    def protect(self, data: bytes) -> bytes:
        return self._call(data, protect=True)

    def unprotect(self, blob: bytes) -> bytes:
        return self._call(blob, protect=False)

    def _call(self, data: bytes, *, protect: bool) -> bytes:
        import ctypes
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        description = wintypes.LPCWSTR if protect else ctypes.POINTER(wintypes.LPWSTR)
        function.argtypes = [ctypes.POINTER(Blob), description, ctypes.POINTER(Blob), ctypes.c_void_p,
                             ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        function.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        def blob_of(raw: bytes):
            buffer = (ctypes.c_ubyte * max(len(raw), 1)).from_buffer_copy(raw or b'\0')
            return Blob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer

        source, keep_source = blob_of(data)
        entropy, keep_entropy = blob_of(self.ENTROPY)
        out = Blob()
        label = 'ETIS agent secrets' if protect else None
        ok = function(ctypes.byref(source), label, ctypes.byref(entropy), None, None, self.UI_FORBIDDEN,
                      ctypes.byref(out))
        if protect:
            ctypes.memset(keep_source, 0, len(keep_source))        # wipe our copy of the plain text
        if not ok:
            raise StateError(DPAPI_FAILED)
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)


class FilePermissionProtector:
    """DEVELOPMENT ONLY (not Windows): no encryption, the file is just owner-only. `status` reports it."""

    name = 'file_permissions_only'

    def protect(self, data: bytes) -> bytes:
        return data

    def unprotect(self, blob: bytes) -> bytes:
        return blob


def default_protector():
    return DpapiProtector() if os.name == 'nt' else FilePermissionProtector()


# ---------------------------------------------------------------- folder permissions

def acl_command(path: Path, user: str) -> list[str]:
    """The `icacls` command that removes inherited rights and gives the current user full control only."""
    return ['icacls', str(path), '/inheritance:r', '/grant:r', f'{user}:(OI)(CI)F']


def restrict_to_current_user(path: Path, *, run=None, environ=None, windows: bool | None = None) -> bool:
    """Make `path` readable by the current user only. True when it worked. Never raises."""
    try:
        # `run` and `environ` are looked up now, not when the module loads, so they can be replaced in tests.
        run = run or subprocess.run
        environ = os.environ if environ is None else environ
        if not (os.name == 'nt' if windows is None else windows):
            os.chmod(path, 0o700)
            return True
        user = environ.get('USERNAME')
        if not user:
            return False
        result = run(acl_command(path, user), capture_output=True, check=False, timeout=15,
                     creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


# ---------------------------------------------------------------- the state folder

class AgentState:
    def __init__(self, directory, *, protector=None, restrict=None):
        self.directory = Path(directory)
        self.protector = protector or default_protector()
        self._restrict = restrict or (lambda path: restrict_to_current_user(path))
        self.acl_restricted: bool | None = None

    def __repr__(self) -> str:
        return 'AgentState()'

    @property
    def config_path(self) -> Path:
        return self.directory / CONFIG_NAME

    @property
    def secrets_path(self) -> Path:
        return self.directory / SECRETS_NAME

    @property
    def queue_path(self) -> Path:
        return self.directory / 'queue.db'

    def ensure(self) -> None:
        """Create the folder, restrict it to this user and write the marker that makes it safe to wipe."""
        created = not self.directory.exists()
        self.directory.mkdir(parents=True, exist_ok=True)
        if created or self.acl_restricted is None:
            self.acl_restricted = self._restrict(self.directory)
        marker = self.directory / MARKER_NAME
        if not marker.exists():
            marker.write_text(MARKER_TEXT, encoding='ascii')

    # ------------------------------------------------------------ config (not secret)

    def save_config(self, config: dict) -> None:
        self.ensure()
        document = {'schema': CONFIG_SCHEMA, **config}
        _atomic_write(self.config_path, json.dumps(document, indent=2, sort_keys=True).encode('utf-8'))

    def load_config(self) -> dict:
        try:
            raw = self.config_path.read_bytes()
        except FileNotFoundError:
            raise StateError(NOT_PAIRED) from None
        except OSError:
            raise StateError(LOCAL_STATE_CORRUPT) from None
        try:
            config = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise StateError(LOCAL_STATE_CORRUPT) from None
        if not isinstance(config, dict) or config.get('schema') != CONFIG_SCHEMA or config.get('status') not in STATUSES:
            raise StateError(LOCAL_STATE_CORRUPT)
        for pin in ('primary_cert_sha256',):
            if not isinstance(config.get(pin), str) or not PIN.fullmatch(config[pin]):
                raise StateError(LOCAL_STATE_CORRUPT)
        return config

    def is_paired(self) -> bool:
        return self.config_path.exists() and self.secrets_path.exists()

    def mark_revoked(self) -> None:
        config = self.load_config()
        config['status'] = 'revoked'
        config.pop('schema', None)
        self.save_config(config)

    # ------------------------------------------------------------ secrets (protected)

    def save_secrets(self, *, agent_token: str, host_key: str, malware_key: str) -> None:
        if not isinstance(agent_token, str) or not agent_token or not HEX_KEY.fullmatch(host_key or '') \
                or not HEX_KEY.fullmatch(malware_key or ''):
            raise StateError(LOCAL_STATE_CORRUPT)
        self.ensure()
        plain = json.dumps({'agent_token': agent_token, 'host_pseudonym_key': host_key,
                            'malware_pseudonym_key': malware_key}).encode('utf-8')
        _atomic_write(self.secrets_path, self.protector.protect(plain))

    def load_secrets(self) -> dict:
        try:
            blob = self.secrets_path.read_bytes()
        except FileNotFoundError:
            raise StateError(NOT_PAIRED) from None
        except OSError:
            raise StateError(RE_PAIR_REQUIRED) from None
        try:
            secrets = json.loads(self.protector.unprotect(blob).decode('utf-8'))
        except StateError:
            raise StateError(RE_PAIR_REQUIRED) from None
        except (UnicodeDecodeError, ValueError):
            raise StateError(RE_PAIR_REQUIRED) from None
        if not isinstance(secrets, dict) or set(secrets) != {'agent_token', 'host_pseudonym_key',
                                                             'malware_pseudonym_key'}:
            raise StateError(RE_PAIR_REQUIRED)
        return secrets

    # ------------------------------------------------------------ uninstall

    def wipe(self) -> bool:
        """Delete the agent folder. Only a folder named `ETIS-Agent` that carries this agent's marker is deleted.
        Returns False when there was nothing to delete. Raises `state_dir_not_agent_owned` for anything else."""
        path = self.directory
        if not path.exists() and not path.is_symlink():
            return False
        marker = path / MARKER_NAME
        try:
            owned = (path.name == STATE_DIR_NAME and path.is_dir() and not path.is_symlink() and marker.is_file()
                     and marker.read_text(encoding='ascii') == MARKER_TEXT)
        except (OSError, UnicodeDecodeError):
            owned = False
        if not owned:
            raise StateError(STATE_DIR_NOT_AGENT_OWNED)
        shutil.rmtree(path)
        return True


def new_key_hex() -> str:
    return token_source.token_hex(32)


def _atomic_write(path: Path, data: bytes) -> None:
    """Write beside the target and replace it, so a crash never leaves a half-written file."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + '.')
    try:
        with os.fdopen(handle, 'wb') as out:
            out.write(data)
        if os.name != 'nt':
            os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


__all__ = ['AgentState', 'DpapiProtector', 'FilePermissionProtector', 'StateError', 'acl_command', 'default_protector',
           'default_state_dir', 'new_key_hex', 'restrict_to_current_user', 'NOT_PAIRED', 'RE_PAIR_REQUIRED',
           'LOCAL_STATE_CORRUPT', 'STATE_DIR_NOT_AGENT_OWNED', 'STATE_DIR_NAME', 'MARKER_NAME', 'DPAPI_UNAVAILABLE',
           'DPAPI_FAILED']