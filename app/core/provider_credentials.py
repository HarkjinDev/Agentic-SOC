"""Agentic SOC v8.0: web-managed API credentials, never sent to browsers on reads.

The encrypted payload is under the private SOC_DATA_DIR volume. A dedicated
SOC_CREDENTIAL_ENCRYPTION_KEY (Fernet) is recommended for production. Without
one, a 0600 generated local key is persisted separately in the same volume:
this prevents accidental clear-text disclosure, NOT full-volume compromise.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from threading import RLock
from cryptography.fernet import Fernet, InvalidToken

PROVIDERS = ('gemini', 'openai', 'anthropic', 'openrouter')
ENV_NAMES = {'gemini': ('GOOGLE_API_KEY', 'GEMINI_API_KEY'),
             'openai': ('OPENAI_API_KEY',), 'anthropic': ('ANTHROPIC_API_KEY',),
             'openrouter': ('OPENROUTER_API_KEY',)}


class CredentialVault:
    def __init__(self, data_dir: Path, master_key: str | None = None):
        data_dir.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self.path = data_dir / '.api-credentials.enc'
        self.keypath = data_dir / '.api-credentials.masterkey'
        if master_key is None:
            master_key = os.getenv('SOC_CREDENTIAL_ENCRYPTION_KEY', '').strip()
        if master_key:
            try:
                key = master_key.encode('ascii')
                Fernet(key)
            except (ValueError, TypeError, UnicodeError) as exc:
                raise ValueError('SOC_CREDENTIAL_ENCRYPTION_KEY must be a valid Fernet key') from exc
        else:
            try:
                fd = os.open(self.keypath, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                try:
                    with os.fdopen(fd, 'wb') as file:
                        file.write(Fernet.generate_key())
                except BaseException:
                    self.keypath.unlink(missing_ok=True)
                    raise
            key = self.keypath.read_bytes().strip()
        self._fernet = Fernet(key)
        self._stored = {}
        if self.path.exists():
            try:
                raw = json.loads(self._fernet.decrypt(self.path.read_bytes()).decode('utf-8'))
                if not isinstance(raw, dict):
                    raise ValueError('Credential vault has invalid data')
                self._stored = {p: str(raw[p]) for p in PROVIDERS if raw.get(p)}
            except (InvalidToken, ValueError, UnicodeError) as exc:
                raise ValueError('Cannot decrypt credential vault: restore original encryption key') from exc

    def _persist(self):
        data = self._fernet.encrypt(json.dumps(self._stored, separators=(',', ':')).encode())
        fd, temp_path = tempfile.mkstemp(prefix='.credentials.', dir=self.path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def set(self, provider: str, secret: str):
        if provider not in PROVIDERS:
            raise ValueError('Unsupported provider')
        if not isinstance(secret, str) or not (8 <= len(secret) <= 512) or secret != secret.strip() or re.search(r'[\s\x00-\x1f]', secret):
            raise ValueError('API key must contain 8–512 non-whitespace characters')
        with self._lock:
            self._stored[provider] = secret
            self._persist()

    def delete(self, provider: str):
        if provider not in PROVIDERS:
            raise ValueError('Unsupported provider')
        with self._lock:
            self._stored.pop(provider, None)
            self._persist()

    def web_configured(self, provider: str) -> bool:
        with self._lock:
            return bool(self._stored.get(provider))

    def get_web(self, provider: str) -> str | None:
        with self._lock:
            return self._stored.get(provider)

    def get(self, provider: str) -> str | None:
        web_key = self.get_web(provider)
        if web_key:
            return web_key
        return next((os.getenv(name) for name in ENV_NAMES.get(provider, ()) if os.getenv(name)), None)

    def status(self):
        return {p: {'configured': bool(self.get(p)),
                    'source': 'web' if self.web_configured(p) else ('environment' if self.get(p) else 'none')}
                for p in PROVIDERS}

    def route_model(self, model: str) -> str:
        provider, sep, suffix = model.partition('/')
        if not sep:
            return model
        name = 'gemini' if provider == 'google' else provider
        if name in PROVIDERS and self.web_configured(name):
            return f'web_{name}/{suffix}'
        return model
