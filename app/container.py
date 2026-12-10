"""Dependency injection container wiring all DATARIN services cleanly."""

from __future__ import annotations

from app.config import Settings
from app.core.cache import TTLCache
from app.core.crypto import KeyRingCipher
from app.core.http_client import SharedHTTPClient
from app.core.logging_utils import SecretScrubber, configure_logging
from app.core.rate_limit import ConcurrencyGuard, SlidingWindowRateLimiter
from app.db.manager import DatabaseManager
from app.db.migrator import run_all_migrations
from app.services.admin_service import AdminService
from app.services.auth_service import AuthService
from app.services.backup_engine import BackupEngine
from app.services.backup_storage import BackupStorageBackend
from app.services.billing_service import BillingService
from app.services.database_service import DatabaseService
from app.services.gateway_service import GatewayService
from app.services.quota_engine import QuotaEngine
from app.services.restore_engine import RestoreEngine
from app.services.security_audit import SecurityAuditService
from app.services.task_queue import TaskQueueService
from app.services.telegram_service import TelegramService
from app.services.token_service import TokenService
from app.services.turnstile import TurnstileService
from app.services.turso_platform import TursoPlatformService


class AppContainer:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.scrubber = SecretScrubber(settings.secret_values_for_scrubbing())
        self.logger = configure_logging(self.scrubber, debug=settings.debug)
        self.http_pool = SharedHTTPClient(settings)
        self.cipher = KeyRingCipher(
            primary_key_secret=settings.master_encryption_key,
            primary_key_id=settings.master_encryption_key_id,
            previous_keys_spec=settings.master_encryption_key_previous,
        )
        self.cache = TTLCache(maxsize=2048, default_ttl=30.0)
        self.rate_limiter = SlidingWindowRateLimiter(max_keys=10000)
        self.concurrency = ConcurrencyGuard(
            global_limit=settings.max_concurrent_queries_global,
            per_user_limit=settings.max_concurrent_queries_per_user,
        )

        # Populated on async start() once http_pool is active
        self.db: DatabaseManager
        self.audit: SecurityAuditService
        self.turnstile: TurnstileService
        self.auth: AuthService
        self.turso_pool: TursoPlatformService
        self.quota: QuotaEngine
        self.tokens: TokenService
        self.gateway: GatewayService
        self.databases: DatabaseService
        self.billing: BillingService
        self.telegram: TelegramService
        self.backup_storage: BackupStorageBackend
        self.backup_engine: BackupEngine
        self.restore_engine: RestoreEngine
        self.tasks: TaskQueueService
        self.admin: AdminService

    async def start(self) -> None:
        await self.http_pool.start()
        self.db = DatabaseManager(self.settings, self.http_pool, self.cipher)
        await run_all_migrations(self.db, self.settings)

        self.audit = SecurityAuditService(self.db, self.scrubber)
        self.turnstile = TurnstileService(self.settings, self.http_pool)
        self.auth = AuthService(
            self.settings, self.db, self.cipher, self.rate_limiter, self.turnstile, self.audit
        )
        self.turso_pool = TursoPlatformService(self.settings, self.db, self.http_pool, self.cipher)
        self.quota = QuotaEngine(self.db)
        self.tokens = TokenService(self.settings, self.db, self.quota, self.cache)
        self.gateway = GatewayService(
            self.settings, self.db, self.tokens, self.quota, self.rate_limiter, self.concurrency, self.audit
        )
        self.databases = DatabaseService(
            self.settings, self.db, self.turso_pool, self.quota, self.gateway
        )
        self.billing = BillingService(
            self.settings, self.db, self.http_pool, self.auth, self.quota, self.turso_pool, self.audit
        )
        self.telegram = TelegramService(
            self.settings, self.db, self.http_pool, self.auth, self.billing, self.quota, self.databases
        )
        self.backup_storage = BackupStorageBackend(self.settings, self.http_pool)
        self.backup_engine = BackupEngine(
            self.settings,
            self.db,
            self.cipher,
            self.backup_storage,
            self.databases,
            self.gateway,
            self.telegram,
            self.turso_pool,
        )
        self.restore_engine = RestoreEngine(
            self.settings,
            self.db,
            self.cipher,
            self.backup_storage,
            self.databases,
            self.backup_engine,
            self.quota,
            self.audit,
        )
        self.tasks = TaskQueueService(
            self.db, self.quota, self.billing, self.backup_engine, self.telegram, self.turso_pool
        )
        self.admin = AdminService(
            self.db, self.billing, self.turso_pool, self.tokens, self.tasks, self.audit
        )

        # Wire Telegram notification & backup/restore callbacks
        self.auth.set_telegram_notifier(self.telegram.send_message)
        self.quota.set_telegram_notifier(self.telegram.send_message)
        self.billing.set_telegram_notifier(self.telegram.send_message)

        async def _tg_backup(uid: str, db_id: str):
            return await self.backup_engine.create_backup(
                user_id=uid, db_id=db_id, trigger_type="MANUAL", lock_for_expiry=False
            )

        async def _tg_restore(tg_id, code, chat_id, msg_id, file_id):
            return await self.restore_engine.restore_via_telegram_reply(
                telegram_id=tg_id,
                restore_code=code,
                chat_id=chat_id,
                replied_message_id=msg_id,
                replied_file_id=file_id,
            )

        self.telegram.bind_backup_restore_handlers(_tg_backup, _tg_restore)

    async def shutdown(self) -> None:
        if hasattr(self, "quota"):
            try:
                await self.quota.flush_all()
            except Exception:
                pass
        await self.http_pool.close()
