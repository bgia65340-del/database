"""Manages the 3 separated Management Turso DBs (Auth, Billing, System)
plus dynamic dispatch to isolated Customer Databases across the 7+ Customer Turso Sources.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.config import Settings
from app.core.crypto import KeyRingCipher
from app.core.http_client import SharedHTTPClient
from app.db.client import DatabaseClient, LocalSQLiteClient, TursoHranaClient
from app.errors import DatarinError, ErrorCode


class DatabaseManager:
    def __init__(
        self,
        settings: Settings,
        http_pool: SharedHTTPClient,
        cipher: KeyRingCipher,
    ) -> None:
        self.settings = settings
        self.http_pool = http_pool
        self.cipher = cipher

        self.auth_db: DatabaseClient = self._init_mgmt_db(
            "turso_01_auth.sqlite",
            settings.turso_auth_db_url,
            settings.turso_auth_db_token,
        )
        self.billing_db: DatabaseClient = self._init_mgmt_db(
            "turso_02_billing.sqlite",
            settings.turso_billing_db_url,
            settings.turso_billing_db_token,
        )
        self.system_db: DatabaseClient = self._init_mgmt_db(
            "turso_03_system.sqlite",
            settings.turso_system_db_url,
            settings.turso_system_db_token,
        )

    def _init_mgmt_db(self, local_filename: str, url: str, token: str) -> DatabaseClient:
        if url and not url.startswith("CHANGE_ME") and "yourorg" not in url and token and not token.startswith("CHANGE_ME"):
            return TursoHranaClient(url=url, auth_token=token, http_client=self.http_pool.client)

        if self.settings.is_production and not self.settings.local_dev_sqlite_dir:
            raise RuntimeError(
                f"Production management Turso database credentials missing for {local_filename}. "
                "Do not rely on Render ephemeral disk for management databases."
            )

        base_dir = Path(self.settings.local_dev_sqlite_dir or "./local_data").resolve() / "mgmt"
        base_dir.mkdir(parents=True, exist_ok=True)
        return LocalSQLiteClient(base_dir / local_filename)

    def customer_local_dir(self, source_code: str) -> Path:
        base_dir = Path(self.settings.local_dev_sqlite_dir or "./local_data").resolve()
        d = base_dir / "customer_sources" / source_code
        d.mkdir(parents=True, exist_ok=True)
        return d

    def get_customer_client(
        self,
        *,
        db_id: str,
        remote_hostname_enc: str,
        remote_rw_token_enc: str,
        remote_ro_token_enc: str,
        provider_mode: str = "TURSO_CLOUD",
    ) -> DatabaseClient:
        """Decrypt customer DB coordinates in memory and instantiate an isolated client.

        Decrypted coordinates are NEVER returned to clients or written to logs.
        """
        aad = f"customer_db:{db_id}"
        try:
            hostname = self.cipher.decrypt_str(remote_hostname_enc, aad=aad)
            rw_token = self.cipher.decrypt_str(remote_rw_token_enc, aad=aad)
            ro_token = self.cipher.decrypt_str(remote_ro_token_enc, aad=aad)
        except Exception as exc:
            raise DatarinError(
                ErrorCode.DATABASE_UNAVAILABLE,
                "Failed to unlock database connection credentials.",
                status_code=503,
            ) from exc

        if provider_mode == "LOCAL_SQLITE" or hostname.startswith("local://"):
            raw_path = hostname[len("local://") :] if hostname.startswith("local://") else hostname
            return LocalSQLiteClient(Path(raw_path))

        return TursoHranaClient(
            url=hostname,
            auth_token=rw_token,
            ro_auth_token=ro_token,
            http_client=self.http_pool.client,
        )
