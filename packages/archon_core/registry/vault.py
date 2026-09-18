"""SecretVault (Phase 9a, audit finding C-4): seal agent HMAC secrets at rest.

The registry used to store each agent's HMAC signing secret as a plaintext
column, so anyone who could read the registry database could impersonate
every agent. Because HMAC verification needs the plaintext secret
server-side, sealing must be reversible: the vault encrypts secrets with
Fernet (AES-128-CBC + HMAC, ``cryptography`` — already a core dependency)
behind a self-describing record:

    v1:fernet:<fernet-token>

Key material never touches the database. Keys come from, in order: an
explicit ``key``, a ``keyfile``, ``ARCHON_SECRET_VAULT_KEY`` (the
KMS/secret-manager injection point), ``ARCHON_SECRET_VAULT_KEYFILE``, or a
deployment-appropriate default (SQLite: a 0600 keyfile next to the registry;
Postgres: fail fast — a shared database MUST get an externally managed key;
in-memory: an ephemeral process key for dev/tests).

Records are tamper-evident: any modification of a sealed record makes
decryption fail closed (None) rather than returning attacker-chosen bytes.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

SCHEME = "fernet"
VERSION = "v1"
SECRET_PREFIX = f"{VERSION}:{SCHEME}:"
ENV_KEY = "ARCHON_SECRET_VAULT_KEY"
ENV_KEYFILE = "ARCHON_SECRET_VAULT_KEYFILE"



from abc import ABC, abstractmethod

class KmsClient(ABC):
    @abstractmethod
    def encrypt(self, key_id: str, plaintext: bytes) -> bytes: ...
    @abstractmethod
    def decrypt(self, key_id: str, ciphertext: bytes) -> bytes: ...

class LocalKmsClient(KmsClient):
    """Development KMS client using a static local key as the KEK."""
    def __init__(self, root_key: bytes):
        self._fernet = Fernet(root_key)
        
    def encrypt(self, key_id: str, plaintext: bytes) -> bytes:
        import base64
        return base64.urlsafe_b64encode(self._fernet.encrypt(plaintext))
        
    def decrypt(self, key_id: str, ciphertext: bytes) -> bytes:
        import base64
        return self._fernet.decrypt(base64.urlsafe_b64decode(ciphertext))

class SecretVault:
    """Encrypts agent secrets for storage; decryption requires the key."""

    def __init__(
        self,
        key: bytes | str | None = None,
        keyfile: str | Path | None = None,
        kms_client = None,
        kms_key_id: str | None = None,
    ) -> None:
        self._kms_client = kms_client
        self._kms_key_id = kms_key_id or os.environ.get("ARCHON_KMS_KEY_ID", "default")
        
        # Legacy/fallback v1 initialization
        if key is not None:
            k = self._coerce_key(key)
            self._fernet = Fernet(k)
            if not self._kms_client:
                self._kms_client = LocalKmsClient(k)
        elif keyfile is not None:
            k = self._load_or_create_keyfile(Path(keyfile))
            self._fernet = Fernet(k)
            if not self._kms_client:
                self._kms_client = LocalKmsClient(k)
        else:
            env_key = os.environ.get(ENV_KEY, "")
            env_keyfile = os.environ.get(ENV_KEYFILE, "")
            if env_key:
                k = self._coerce_key(env_key)
                self._fernet = Fernet(k)
                if not self._kms_client:
                    self._kms_client = LocalKmsClient(k)
            elif env_keyfile:
                k = self._load_or_create_keyfile(Path(env_keyfile))
                self._fernet = Fernet(k)
                if not self._kms_client:
                    self._kms_client = LocalKmsClient(k)
            else:
                k = Fernet.generate_key()
                self._fernet = Fernet(k)
                if not self._kms_client:
                    self._kms_client = LocalKmsClient(k)

    # -- construction helpers ------------------------------------------------

    @staticmethod
    def generate_key() -> bytes:
        """A fresh urlsafe-b64 key (32 bytes) for env/secret-manager storage."""
        return Fernet.generate_key()

    @staticmethod
    def _coerce_key(key: bytes | str) -> bytes:
        if isinstance(key, str):
            key = key.encode("utf-8")
        try:
            Fernet(key)
        except Exception as exc:  # ValueError / TypeError from cryptography
            raise ValueError(
                "ARCHON_SECRET_VAULT_KEY must be a 32-byte urlsafe-base64 key "
                "(see SecretVault.generate_key)"
            ) from exc
        return key

    @staticmethod
    def _load_or_create_keyfile(path: Path) -> bytes:
        try:
            return path.read_bytes().strip()
        except FileNotFoundError:
            key = Fernet.generate_key()
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
            return key

    # -- sealing API ----------------------------------------------------------

    def seal(self, agent_id: str, secret: str) -> str:
        """Encrypt ``secret`` into a storable self-describing record."""
        if not isinstance(secret, str) or not secret:
            raise ValueError("api_secret must be a non-empty string")
            
        # V2 Envelope Encryption
        # 1. Generate local ephemeral DEK
        dek = Fernet.generate_key()
        f = Fernet(dek)
        
        # 2. Encrypt the secret with DEK
        token = f.encrypt(secret.encode("utf-8")).decode("utf-8")
        
        # 3. Encrypt the DEK with KEK (KMS)
        encrypted_dek = self._kms_client.encrypt(self._kms_key_id, dek).decode("utf-8")
        
        return f"v2:envelope:{self._kms_key_id}:{encrypted_dek}:{token}"

    def open_secret(self, agent_id: str, record: str | None) -> str | None:
        """Decrypt a sealed record; None for tampered/garbage/foreign records."""
        if not record:
            return None
            
        parts = record.split(":")
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "fernet":
            # Dual-version decryption: V1 fallback
            token = parts[2].encode("utf-8")
            try:
                return self._fernet.decrypt(token).decode("utf-8")
            except (InvalidToken, UnicodeDecodeError):
                return None
                
        if len(parts) >= 5 and parts[0] == "v2" and parts[1] == "envelope":
            # V2 Envelope Decryption
            kms_key_id = parts[2]
            encrypted_dek = parts[3].encode("utf-8")
            token = parts[4].encode("utf-8")
            
            try:
                dek = self._kms_client.decrypt(kms_key_id, encrypted_dek)
                f = Fernet(dek)
                return f.decrypt(token).decode("utf-8")
            except Exception:
                return None
                
        return None

    def verify(self, agent_id: str, secret: str, record: str | None) -> bool:
        """True when ``secret`` matches the sealed ``record`` for ``agent_id``."""
        if not isinstance(secret, str) or not secret:
            return False
        opened = self.open_secret(agent_id, record)
        return opened is not None and opened == secret

    def is_sealed(self, record: str | None) -> bool:
        """True when ``record`` is already a sealed vault record."""
        return bool(record) and (record.startswith(SECRET_PREFIX) or record.startswith("v2:envelope:"))

    # -- deployment defaults ---------------------------------------------------

    @classmethod
    def for_sqlite(cls, registry_path: str | Path) -> "SecretVault":
        """SQLite default: env key if provided, else a 0600 keyfile next to
        the registry database (documented: keep the keyfile on a separate
        volume from the DB in production). An in-memory database gets an
        ephemeral key — there is nothing on disk to persist a keyfile for."""
        env_key = os.environ.get(ENV_KEY, "")
        if env_key:
            return cls(key=env_key)
        if str(registry_path) == ":memory:":
            return cls.ephemeral()
        return cls(keyfile=Path(f"{registry_path}.vaultkey"))

    @classmethod
    def for_postgres(cls) -> "SecretVault":
        """Postgres default: require an externally managed key. A shared
        database with a co-located key would defeat the point of sealing."""
        if os.environ.get(ENV_KEY, ""):
            return cls()
        raise RuntimeError(
            f"PostgresRegistry requires {ENV_KEY} (32-byte urlsafe-base64, "
            "from your secret manager) so agent secrets are encrypted at "
            "rest; refusing to store plaintext or co-locate the key."
        )

    @classmethod
    def ephemeral(cls) -> "SecretVault":
        """Fresh process key: fine for in-memory/dev use, never for a
        persistent backend (a restart would lose every agent's secret)."""
        return cls(key=cls.generate_key())


def keyfile_mode_ok(path: str | Path) -> bool:
    """Best-effort check that a keyfile is not group/world readable."""
    try:
        return stat.S_IMODE(os.stat(path).st_mode) & 0o077 == 0
    except OSError:
        return False
