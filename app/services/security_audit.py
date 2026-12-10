"""Security event logging and Admin audit trail persisted to Turso 03 (System DB).

Every payload is passed through SecretScrubber before persistence so no API tokens,
Turso credentials, passwords, or keys ever reach log tables.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional

from app.core.crypto import generate_short_id
from app.core.logging_utils import SecretScrubber
from app.core.timezone import utc_now_iso
from app.db.manager import DatabaseManager

logger = logging.getLogger("datarin.audit")


class SecurityAuditService:
    def __init__(self, db: DatabaseManager, scrubber: SecretScrubber) -> None:
        self.db = db
        self.scrubber = scrubber

    def _safe_json(self, obj: Optional[Dict[str, Any]]) -> str:
        if not obj:
            return "{}"
        raw = json.dumps(obj, ensure_ascii=False, default=str)
        return self.scrubber.scrub(raw)[:4000]

    async def log_security(
        self,
        *,
        event_type: str,
        severity: str = "INFO",
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        sev = severity.upper()
        if sev not in {"INFO", "WARN", "HIGH", "CRITICAL"}:
            sev = "INFO"
        try:
            await self.db.system_db.execute(
                """
                INSERT INTO security_logs (
                    id, event_type, severity, user_id, ip_address, request_id, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    generate_short_id("sec"),
                    event_type,
                    sev,
                    user_id,
                    ip_address,
                    request_id,
                    self._safe_json(details),
                    utc_now_iso(),
                ],
            )
        except Exception as exc:
            logger.error("Failed writing security_log (%s): %s", event_type, type(exc).__name__)

    async def log_audit(
        self,
        *,
        actor_id: str,
        actor_role: str,
        action: str,
        target_type: str,
        target_id: Optional[str] = None,
        reason: Optional[str] = None,
        before: Optional[Dict[str, Any]] = None,
        after: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> None:
        try:
            await self.db.system_db.execute(
                """
                INSERT INTO audit_logs (
                    id, actor_id, actor_role, action, target_type, target_id,
                    reason, before_json, after_json, ip_address, request_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    generate_short_id("aud"),
                    actor_id,
                    actor_role,
                    action,
                    target_type,
                    target_id,
                    self.scrubber.scrub(reason or "")[:500] if reason else None,
                    self._safe_json(before) if before is not None else None,
                    self._safe_json(after) if after is not None else None,
                    ip_address,
                    request_id,
                    utc_now_iso(),
                ],
            )
        except Exception as exc:
            logger.error("Failed writing audit_log (%s): %s", action, type(exc).__name__)
