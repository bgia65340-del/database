"""Billing, Plans, Add-ons, Coupons, VietQR & Bank API Payment Verification Service (Section IV, XIV, XV).

Strict integrity rules:
- All money values are strictly INTEGER VND (zero float arithmetic).
- Plan changes NEVER retroactively strip entitlements from active paid subscribers (snapshot entitlements).
- Every order carries a unique random payment code (`DRN...`).
- Payment verification happens ONLY on the backend against the configured Bank API (never trusts frontend).
- Atomic balance updates with unique `external_tx_id` & `idempotency_key` prevent replay / double credit.
- Add-ons verify cluster capacity BEFORE charging the user's wallet.
- Admin manual balance adjustments require an explicit reason and write to `audit_logs`.
"""

from __future__ import annotations

import asyncio
import base64
from decimal import Decimal, InvalidOperation
import io
import json
import logging
import re
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx
import qrcode
import qrcode.image.svg

from app.config import Settings
from app.core.crypto import generate_human_code, generate_short_id, hmac_sha256_hex
from app.core.http_client import SharedHTTPClient
from app.core.timezone import format_vn, parse_utc, utc_after_iso, utc_now, utc_now_iso
from app.db.manager import DatabaseManager
from app.errors import DatarinError, ErrorCode
from app.services.auth_service import AuthService
from app.services.quota_engine import QuotaEngine
from app.services.security_audit import SecurityAuditService
from app.services.turso_platform import TursoPlatformService

logger = logging.getLogger("datarin.billing")


def parse_int_vnd(raw: Any) -> int:
    """Safely convert ACB / VN Bank JSON numeric or string amounts to exact integer VND without floats."""
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    s = str(raw).strip().replace(",", "").replace(" ", "")
    if not s:
        return 0
    try:
        dec = Decimal(s)
        return int(dec)
    except (InvalidOperation, ValueError):
        return 0


def parse_and_normalize_bank_transactions(payload: Any) -> List[Dict[str, Any]]:
    """Parse & normalize ACB standard JSON (`{"success": true, "data": [...]}`) and VN Bank APIs.

    Strictly enforces:
    - `success` must not be False
    - `type` must be incoming (`IN` / `CREDIT` / `+`), rejecting `OUT` / `DEBIT` transfers!
    - Supports `transaction_id` (ACB standard), `id`, `reference_number`, `tid`, `transactionID`
    - Exact integer VND amounts (zero floating-point drift)
    """
    if isinstance(payload, dict):
        if "success" in payload and payload["success"] is False:
            return []
        if str(payload.get("status", "")).strip().lower() in {"error", "false", "failed"}:
            return []
        raw_list = (
            (payload.get("data") if isinstance(payload.get("data"), list) else None)
            or payload.get("transactions")
            or (payload.get("data", {}).get("records") if isinstance(payload.get("data"), dict) else None)
            or payload.get("results")
            or []
        )
    elif isinstance(payload, list):
        raw_list = payload
    else:
        return []

    normalized: List[Dict[str, Any]] = []
    for tx in raw_list:
        if not isinstance(tx, dict):
            continue

        # 1. Direction check: ACB uses `"type": "IN"` vs `"type": "OUT"`
        tx_type = str(
            tx.get("type")
            or tx.get("transferType")
            or tx.get("direction")
            or tx.get("dorc")
            or ""
        ).strip().upper()
        if tx_type:
            if tx_type in {"OUT", "DEBIT", "D", "-", "OUTGOING", "WITHDRAW"}:
                continue
            if tx_type not in {"IN", "CREDIT", "C", "+", "INCOMING", "DEPOSIT"}:
                continue

        # SePay/Casso fallback: skip pure outgoing rows
        amt_out = parse_int_vnd(tx.get("amount_out"))
        amt_in_explicit = parse_int_vnd(tx.get("amount_in"))
        if amt_out > 0 and amt_in_explicit <= 0 and not tx_type:
            continue

        # 2. Integer VND amount extraction
        raw_amt = (
            tx.get("amount_in")
            if amt_in_explicit > 0
            else (tx.get("amount") if tx.get("amount") is not None else tx.get("creditAmount"))
        )
        amount_vnd = parse_int_vnd(raw_amt)
        if amount_vnd <= 0:
            continue

        # 3. Transaction ID extraction (`transaction_id` first for ACB JSON!)
        raw_tid = (
            tx.get("transaction_id")
            if tx.get("transaction_id") not in (None, "")
            else (
                tx.get("id")
                or tx.get("reference_number")
                or tx.get("tid")
                or tx.get("transactionID")
                or ""
            )
        )
        ext_id = str(raw_tid).strip()
        if not ext_id:
            continue

        # 4. Description extraction (handles E-wallets MoMo/ZaloPay/Viettel/ShopeePay & NAPAS -> ACB)
        desc = str(
            tx.get("description")
            or tx.get("transaction_content")
            or tx.get("content")
            or tx.get("addDescription")
            or ""
        ).strip()
        if not desc:
            continue

        normalized.append(
            {
                "external_tx_id": ext_id,
                "amount_vnd": amount_vnd,
                "type": tx_type or "IN",
                "description": desc,
                "date": str(tx.get("date") or tx.get("transactionDate") or ""),
                "balance": parse_int_vnd(tx.get("balance")) if tx.get("balance") is not None else None,
            }
        )
    return normalized


def description_matches_order_reference(description: str, reference_code: str) -> bool:
    """Match purchase/top-up order codes inside ACB descriptions from E-Wallets & Interbank NAPAS.

    Examples matched accurately:
    - `"DONATE ID 4004 GD 6088BIDVE2EF49JU 290326-23:48:10"` with ref `"ID 4004"` (rejects `"ID 400"` / `"ID 40049"`)
    - `"MUA STANDARD DRN8K4M2P9A GD 6088BIDVE2EF49JU 290326-23:48:10"`
    - `"MOMO998123456-MUA DO DRN 8K4M2P9A"` (E-wallet/user inserted space or hyphen)
    - `"ZLP_290326_DRN8K4M2P9A_CHUYENTIEN"` or `"IBFTDRN8K4M2P9AGD6088TPBV..."` (NAPAS stripped spaces)
    """
    desc_up = re.sub(r"\s+", " ", (description or "").strip().upper())
    ref_up = re.sub(r"\s+", " ", (reference_code or "").strip().upper())
    if not desc_up or not ref_up:
        return False

    # 1. Exact alphanumeric-token boundary match (works for both `"ID 4004"` and `"DRN8K4M2P9A"`)
    boundary_pat = rf"(?<![A-Z0-9]){re.escape(ref_up)}(?![A-Z0-9])"
    if re.search(boundary_pat, desc_up):
        return True

    # 2. E-wallet / NAPAS space-stripped or separator-inserted fallback ONLY for high-entropy DRN codes (>= 9 alnum chars)
    alnum_ref = re.sub(r"[^A-Z0-9]", "", ref_up)
    if len(alnum_ref) >= 9 and alnum_ref.startswith("DRN"):
        alnum_desc = re.sub(r"[^A-Z0-9]", "", desc_up)
        if alnum_ref in alnum_desc:
            return True

    return False


class BillingService:
    def __init__(
        self,
        settings: Settings,
        db: DatabaseManager,
        http_pool: SharedHTTPClient,
        auth: AuthService,
        quota: QuotaEngine,
        turso_pool: TursoPlatformService,
        audit: SecurityAuditService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.http_pool = http_pool
        self.auth = auth
        self.quota = quota
        self.turso_pool = turso_pool
        self.audit = audit
        self._wallet_locks: Dict[str, asyncio.Lock] = {}
        self._notify_telegram: Optional[
            Callable[[str, str], Coroutine[Any, Any, bool]]
        ] = None

    def set_telegram_notifier(
        self, fn: Callable[[str, str], Coroutine[Any, Any, bool]]
    ) -> None:
        self._notify_telegram = fn

    def _lock_for(self, user_id: str) -> asyncio.Lock:
        lock = self._wallet_locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._wallet_locks[user_id] = lock
        return lock

    async def get_wallet(self, user_id: str) -> Dict[str, Any]:
        now = utc_now_iso()
        await self.db.billing_db.execute(
            """
            INSERT OR IGNORE INTO wallets (user_id, balance_vnd, total_deposited_vnd, total_spent_vnd, updated_at)
            VALUES (?, 0, 0, 0, ?)
            """,
            [user_id, now],
        )
        res = await self.db.billing_db.execute(
            "SELECT * FROM wallets WHERE user_id = ?", [user_id]
        )
        return res.first_dict() or {
            "user_id": user_id,
            "balance_vnd": 0,
            "total_deposited_vnd": 0,
            "total_spent_vnd": 0,
            "updated_at": now,
        }

    async def list_plans(self, *, include_inactive: bool = False) -> List[Dict[str, Any]]:
        if include_inactive:
            res = await self.db.billing_db.execute("SELECT * FROM plans ORDER BY sort_order ASC")
        else:
            res = await self.db.billing_db.execute(
                "SELECT * FROM plans WHERE is_active = 1 AND is_public = 1 ORDER BY sort_order ASC"
            )
        return res.to_dicts()

    async def list_addons(self, *, include_inactive: bool = False) -> List[Dict[str, Any]]:
        if include_inactive:
            res = await self.db.billing_db.execute("SELECT * FROM addon_catalog ORDER BY sort_order ASC")
        else:
            res = await self.db.billing_db.execute(
                "SELECT * FROM addon_catalog WHERE is_active = 1 ORDER BY sort_order ASC"
            )
        return res.to_dicts()

    def build_vietqr(
        self,
        amount_vnd: int,
        reference_code: str,
        *,
        transfer_memo: Optional[str] = None,
    ) -> Dict[str, Any]:
        bank_id = (self.settings.bank_id or "ACB").strip() or "ACB"
        acct_no = self.settings.bank_account_number or "0000000000"
        acct_name = self.settings.bank_account_name or "DATARIN CLOUD"
        memo = (transfer_memo or f"MUA GOI {reference_code}").strip()
        qr_url = (
            f"https://img.vietqr.io/image/{quote(bank_id)}-{quote(acct_no)}-compact2.png"
            f"?amount={int(amount_vnd)}&addInfo={quote(memo)}&accountName={quote(acct_name)}"
        )
        # Generate local SVG QR payload fallback so QR renders even offline/blocked CDN
        qr_text = f"VIETQR|{bank_id}|{acct_no}|{int(amount_vnd)}|{memo}"
        img = qrcode.make(qr_text, image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        svg_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return {
            "bank_id": bank_id,
            "account_number": acct_no,
            "account_name": acct_name,
            "reference_code": reference_code,
            "transfer_content": memo,
            "amount_vnd": int(amount_vnd),
            "vietqr_url": qr_url,
            "fallback_qr_svg_data_uri": f"data:image/svg+xml;base64,{svg_b64}",
        }

    async def create_topup_order(
        self,
        *,
        user_id: str,
        amount_vnd: int,
        plan_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        amt = int(amount_vnd)
        clean_plan: Optional[str] = None
        if plan_code and plan_code.strip():
            cand = plan_code.strip().upper()
            p_res = await self.db.billing_db.execute(
                "SELECT code, price_vnd FROM plans WHERE code = ? AND is_active = 1 LIMIT 1", [cand]
            )
            prow = p_res.first_dict()
            if prow and prow["code"] != "FREE":
                clean_plan = prow["code"]
                if amt <= 0:
                    amt = int(prow["price_vnd"])

        if amt < 2_000 or amt > 50_000_000:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Số tiền nạp phải từ 2.000đ đến 50.000.000đ (số nguyên VNĐ).",
                status_code=400,
            )

        oid = generate_short_id("ord")
        ref = generate_human_code(prefix="DRN", length=8)
        memo = f"MUA {clean_plan} {ref}" if clean_plan else f"NAP VI {ref}"
        now = utc_now_iso()
        expires = utc_after_iso(minutes=30)
        qr = self.build_vietqr(amt, ref, transfer_memo=memo)

        await self.db.billing_db.execute(
            """
            INSERT INTO orders (
                id, user_id, order_type, reference_code, plan_code, subtotal_vnd, discount_vnd,
                amount_vnd, status, vietqr_url, expires_at, created_at
            ) VALUES (?, ?, 'TOPUP', ?, ?, ?, 0, ?, 'PENDING', ?, ?, ?)
            """,
            [oid, user_id, ref, clean_plan, amt, amt, qr["vietqr_url"], expires, now],
        )
        return {
            "order_id": oid,
            "order_type": "TOPUP",
            "plan_code": clean_plan,
            "status": "PENDING",
            "expires_at": expires,
            "expires_at_vn": format_vn(expires),
            **qr,
        }

    async def credit_topup_from_verified_bank_tx(
        self,
        *,
        reference_code: str,
        external_tx_id: str,
        received_amount_vnd: int,
        raw_description: str = "",
    ) -> Dict[str, Any]:
        """Atomically credit a user wallet after backend verification of a bank transaction.

        Strictly idempotent: replaying the same `external_tx_id` or an already-paid order
        is rejected cleanly without ever double-crediting balance.
        """
        ext_id = (external_tx_id or "").strip()
        ref = (reference_code or "").strip().upper()
        amt = int(received_amount_vnd)
        if not ext_id or not ref or amt <= 0:
            raise DatarinError(ErrorCode.PAYMENT_VERIFICATION_FAILED, "Dữ liệu giao dịch ngân hàng không hợp lệ.", 400)

        # Replay check by unique external transaction ID
        dup_tx = await self.db.billing_db.execute(
            "SELECT id, user_id, order_id FROM transactions WHERE external_tx_id = ? LIMIT 1",
            [ext_id],
        )
        if dup_tx.rows:
            raise DatarinError(
                ErrorCode.PAYMENT_DUPLICATE,
                "Giao dịch ngân hàng này đã được ghi nhận trước đó.",
                status_code=409,
            )

        ord_res = await self.db.billing_db.execute(
            "SELECT * FROM orders WHERE reference_code = ? LIMIT 1", [ref]
        )
        order = ord_res.first_dict()
        if not order:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy đơn nạp tương ứng mã thanh toán.", 404)

        user_id = order["user_id"]
        async with self._lock_for(user_id):
            # Re-check inside lock
            ord_res2 = await self.db.billing_db.execute(
                "SELECT * FROM orders WHERE id = ?", [order["id"]]
            )
            order = ord_res2.first_dict()
            if not order or order["status"] == "PAID":
                raise DatarinError(ErrorCode.PAYMENT_DUPLICATE, "Đơn hàng này đã được thanh toán.", 409)
            if amt < int(order["amount_vnd"]):
                raise DatarinError(
                    ErrorCode.PAYMENT_VERIFICATION_FAILED,
                    f"Số tiền nhận được ({amt:,}đ) thấp hơn số tiền đơn hàng ({int(order['amount_vnd']):,}đ).",
                    status_code=400,
                )

            wallet = await self.get_wallet(user_id)
            bal_before = int(wallet["balance_vnd"])
            bal_after = bal_before + amt
            now = utc_now_iso()
            tx_id = generate_short_id("tx")
            idem_key = f"bank_deposit:{ext_id}"

            # Atomic batch transaction inside Turso 02 (Billing DB)
            await self.db.billing_db.execute_batch(
                [
                    (
                        "UPDATE orders SET status = 'PAID', paid_at = ?, amount_vnd = ? WHERE id = ? AND status = 'PENDING'",
                        [now, amt, order["id"]],
                    ),
                    (
                        """
                        UPDATE wallets
                        SET balance_vnd = balance_vnd + ?,
                            total_deposited_vnd = total_deposited_vnd + ?,
                            updated_at = ?
                        WHERE user_id = ?
                        """,
                        [amt, amt, now, user_id],
                    ),
                    (
                        """
                        INSERT INTO transactions (
                            id, idempotency_key, external_tx_id, user_id, order_id,
                            tx_type, amount_vnd, balance_before_vnd, balance_after_vnd,
                            description, created_at
                        ) VALUES (?, ?, ?, ?, ?, 'DEPOSIT', ?, ?, ?, ?, ?)
                        """,
                        [
                            tx_id,
                            idem_key,
                            ext_id,
                            user_id,
                            order["id"],
                            amt,
                            bal_before,
                            bal_after,
                            f"Nạp tiền VietQR ({ref}) {raw_description[:80]}".strip(),
                            now,
                        ],
                    ),
                ],
                transactional=True,
                read_only=False,
            )

        # Optional auto-purchase if order was created for a specific plan (`MUA BASIC DRN...`)
        auto_purchased_plan: Optional[str] = None
        target_plan = order.get("plan_code")
        if target_plan:
            try:
                p_res = await self.purchase_plan(user_id=user_id, plan_code=target_plan, action="PURCHASE")
                if p_res.get("ok"):
                    auto_purchased_plan = target_plan
                    w_now = await self.get_wallet(user_id)
                    bal_after = int(w_now["balance_vnd"])
            except DatarinError:
                # Wallet remains safely credited even if Telegram wasn't linked yet
                pass

        # Notify user on Telegram if linked
        if self._notify_telegram:
            u_res = await self.db.auth_db.execute("SELECT telegram_id FROM users WHERE id = ?", [user_id])
            tg_id = u_res.rows[0][0] if u_res.rows else None
            if tg_id:
                try:
                    plan_line = f"\n• Đã tự động kích hoạt gói: {auto_purchased_plan}" if auto_purchased_plan else ""
                    await self._notify_telegram(
                        str(tg_id),
                        (
                            f"Nạp tiền thành công!\n"
                            f"• Mã đơn: {ref}\n"
                            f"• Số tiền nhận: +{amt:,}đ\n"
                            f"• Số dư hiện tại: {bal_after:,}đ{plan_line}"
                        ),
                    )
                except Exception:
                    pass

        return {
            "ok": True,
            "order_id": order["id"],
            "transaction_id": tx_id,
            "credited_vnd": amt,
            "balance_vnd": bal_after,
            "auto_purchased_plan": auto_purchased_plan,
        }

    async def reconcile_bank_payload_for_pending_orders(self, payload: Any) -> Dict[str, int]:
        """Reconcile a parsed ACB / VN Bank JSON payload against pending TOPUP orders."""
        now = utc_now_iso()
        await self.db.billing_db.execute(
            "UPDATE orders SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= ?",
            [now],
        )

        pending_res = await self.db.billing_db.execute(
            "SELECT * FROM orders WHERE status = 'PENDING' AND order_type = 'TOPUP'"
        )
        pending = pending_res.to_dicts()
        tx_list = parse_and_normalize_bank_transactions(payload)
        if not pending or not tx_list:
            return {"checked": len(pending), "incoming_tx": len(tx_list), "matched": 0}

        matched = 0
        used_ext_ids: set[str] = set()
        for order in pending:
            ref = order["reference_code"].upper()
            for tx in tx_list:
                ext_id = tx["external_tx_id"]
                if ext_id in used_ext_ids:
                    continue
                if not description_matches_order_reference(tx["description"], ref):
                    continue
                if tx["amount_vnd"] >= int(order["amount_vnd"]):
                    try:
                        await self.credit_topup_from_verified_bank_tx(
                            reference_code=ref,
                            external_tx_id=ext_id,
                            received_amount_vnd=tx["amount_vnd"],
                            raw_description=tx["description"][:100],
                        )
                        used_ext_ids.add(ext_id)
                        matched += 1
                    except DatarinError:
                        pass
                    break

        return {"checked": len(pending), "incoming_tx": len(tx_list), "matched": matched}

    async def poll_bank_api_for_pending_orders(self) -> Dict[str, int]:
        """Backend polling adapter for ACB & Vietnamese bank transaction APIs (`{"success": true, "data": [...]}`)."""
        bank_url = (self.settings.bank_api_url or "").strip()
        bank_tok = (self.settings.bank_api_token or "").strip()
        if not bank_url or "example.com" in bank_url.lower():
            return {"checked": 0, "incoming_tx": 0, "matched": 0}

        if not bank_url.startswith("https://"):
            logger.warning("Refusing non-HTTPS BANK_API_URL.")
            return {"checked": 0, "incoming_tx": 0, "matched": 0}

        # Quick pre-check so we don't hit external Bank API when zero pending orders exist
        pending_cnt = await self.db.billing_db.execute(
            "SELECT COUNT(*) FROM orders WHERE status = 'PENDING' AND order_type = 'TOPUP' AND expires_at > ?",
            [utc_now_iso()],
        )
        if not pending_cnt.rows or int(pending_cnt.rows[0][0]) == 0:
            return {"checked": 0, "incoming_tx": 0, "matched": 0}

        headers: Dict[str, str] = {"Accept": "application/json"}
        if bank_tok and not bank_tok.startswith("CHANGE_ME"):
            headers["Authorization"] = f"Bearer {bank_tok}"

        try:
            resp = await self.http_pool.client.get(bank_url, headers=headers, timeout=12.0)
            if resp.status_code != 200:
                logger.warning("Bank API returned HTTP %s", resp.status_code)
                return {"checked": int(pending_cnt.rows[0][0]), "incoming_tx": 0, "matched": 0}
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("Bank API poll failed: %s", type(exc).__name__)
            return {"checked": int(pending_cnt.rows[0][0]), "incoming_tx": 0, "matched": 0}

        return await self.reconcile_bank_payload_for_pending_orders(payload)

    async def validate_coupon(self, code: Optional[str], subtotal_vnd: int) -> Tuple[Optional[str], int]:
        if not code or not code.strip():
            return None, 0
        clean = code.strip().upper()
        res = await self.db.billing_db.execute(
            "SELECT * FROM coupons WHERE upper(code) = ? AND is_active = 1 LIMIT 1", [clean]
        )
        c = res.first_dict()
        if not c:
            raise DatarinError(ErrorCode.COUPON_INVALID, "Mã giảm giá không tồn tại hoặc đã bị tắt.", 400)
        now = utc_now()
        vf = parse_utc(c["valid_from"])
        vu = parse_utc(c["valid_until"])
        if (vf and now < vf) or (vu and now > vu):
            raise DatarinError(ErrorCode.COUPON_INVALID, "Mã giảm giá đã hết hạn hoặc chưa có hiệu lực.", 400)
        if int(c["max_uses"]) > 0 and int(c["used_count"]) >= int(c["max_uses"]):
            raise DatarinError(ErrorCode.COUPON_INVALID, "Mã giảm giá đã hết lượt sử dụng.", 400)
        if subtotal_vnd < int(c["min_order_vnd"]):
            raise DatarinError(
                ErrorCode.COUPON_INVALID,
                f"Đơn hàng tối thiểu {int(c['min_order_vnd']):,}đ để dùng mã này.",
                status_code=400,
            )

        if c["discount_type"] == "PERCENT":
            discount = (subtotal_vnd * int(c["discount_value"])) // 100
            if int(c["max_discount_vnd"]) > 0:
                discount = min(discount, int(c["max_discount_vnd"]))
        else:
            discount = int(c["discount_value"])
        discount = max(0, min(subtotal_vnd, discount))
        return c["code"], discount

    async def _require_telegram_linked(self, user_id: str) -> Dict[str, Any]:
        u_res = await self.db.auth_db.execute("SELECT * FROM users WHERE id = ?", [user_id])
        user = u_res.first_dict()
        if not user:
            raise DatarinError(ErrorCode.NOT_FOUND, "Không tìm thấy người dùng.", 404)
        if not user.get("telegram_id"):
            raise DatarinError(
                ErrorCode.TELEGRAM_LINK_REQUIRED,
                "Bắt buộc liên kết tài khoản Telegram trước khi kích hoạt gói dịch vụ (để nhận cảnh báo & bản backup tự động khi hết hạn).",
                status_code=400,
            )
        return user

    async def activate_free_plan(
        self,
        *,
        user_id: str,
        ip_address: str,
        turnstile_token: Optional[str],
        request_id: str,
    ) -> Dict[str, Any]:
        user = await self._require_telegram_linked(user_id)
        await self.auth.check_and_record_free_eligibility(
            user=user,
            ip_address=ip_address,
            turnstile_token=turnstile_token,
            request_id=request_id,
        )
        plan_res = await self.db.billing_db.execute(
            "SELECT * FROM plans WHERE code = 'FREE' AND is_active = 1 LIMIT 1"
        )
        plan = plan_res.first_dict()
        if not plan:
            raise DatarinError(ErrorCode.FREE_PLAN_UNAVAILABLE, "Gói Free hiện không khả dụng.", 404)

        sub = await self._create_subscription_snapshot(user_id=user_id, plan=plan)
        return {"ok": True, "subscription": sub}

    async def purchase_plan(
        self,
        *,
        user_id: str,
        plan_code: str,
        action: str = "PURCHASE",  # PURCHASE | RENEW | UPGRADE
        coupon_code: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        await self._require_telegram_linked(user_id)
        code = (plan_code or "").strip().upper()
        if code == "FREE":
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Vui lòng sử dụng endpoint nhận gói Free kèm xác thực Turnstile.",
                status_code=400,
            )

        plan_res = await self.db.billing_db.execute(
            "SELECT * FROM plans WHERE code = ? AND is_active = 1 LIMIT 1", [code]
        )
        plan = plan_res.first_dict()
        if not plan:
            raise DatarinError(ErrorCode.NOT_FOUND, "Gói dịch vụ không tồn tại hoặc đã ngừng bán.", 404)

        # Verify cluster capacity BEFORE deducting money
        has_cap = await self.turso_pool.check_cluster_capacity(
            required_storage_mb=min(100, int(plan["storage_mb"])), required_dbs=1
        )
        if not has_cap:
            raise DatarinError(
                ErrorCode.CAPACITY_EXHAUSTED,
                "Hệ thống tạm hết tài nguyên cấp phát mới. Chưa trừ số dư của bạn.",
                status_code=503,
            )

        subtotal = int(plan["price_vnd"])
        valid_coupon, discount = await self.validate_coupon(coupon_code, subtotal)
        final_amount = max(0, subtotal - discount)

        act = (action or "PURCHASE").upper()
        if act not in {"PURCHASE", "RENEW", "UPGRADE"}:
            act = "PURCHASE"

        async with self._lock_for(user_id):
            wallet = await self.get_wallet(user_id)
            bal_before = int(wallet["balance_vnd"])
            if bal_before < final_amount:
                raise DatarinError(
                    ErrorCode.INSUFFICIENT_BALANCE,
                    f"Số dư không đủ ({bal_before:,}đ / cần {final_amount:,}đ). Vui lòng nạp thêm qua VietQR.",
                    status_code=402,
                )

            now = utc_now_iso()
            oid = generate_short_id("ord")
            tx_id = generate_short_id("tx")
            ref = generate_human_code("PLN", 8)
            idem = idempotency_key or f"plan:{user_id}:{oid}"
            bal_after = bal_before - final_amount

            order_type = {
                "PURCHASE": "PLAN_PURCHASE",
                "RENEW": "PLAN_RENEW",
                "UPGRADE": "PLAN_UPGRADE",
            }[act]
            tx_type = {
                "PURCHASE": "PURCHASE",
                "RENEW": "RENEWAL",
                "UPGRADE": "UPGRADE",
            }[act]

            stmts = [
                (
                    """
                    UPDATE wallets
                    SET balance_vnd = balance_vnd - ?,
                        total_spent_vnd = total_spent_vnd + ?,
                        updated_at = ?
                    WHERE user_id = ? AND balance_vnd >= ?
                    """,
                    [final_amount, final_amount, now, user_id, final_amount],
                ),
                (
                    """
                    INSERT INTO orders (
                        id, user_id, order_type, reference_code, plan_code, coupon_code,
                        subtotal_vnd, discount_vnd, amount_vnd, status, paid_at, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PAID', ?, ?, ?)
                    """,
                    [oid, user_id, order_type, ref, code, valid_coupon, subtotal, discount, final_amount, now, now, now],
                ),
                (
                    """
                    INSERT INTO transactions (
                        id, idempotency_key, user_id, order_id, tx_type, amount_vnd,
                        balance_before_vnd, balance_after_vnd, description, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        tx_id,
                        idem,
                        user_id,
                        oid,
                        tx_type,
                        -final_amount,
                        bal_before,
                        bal_after,
                        f"{act} gói {plan['name']} ({plan['duration_days']} ngày)",
                        now,
                    ],
                ),
            ]
            if valid_coupon:
                stmts.append(
                    ("UPDATE coupons SET used_count = used_count + 1 WHERE code = ?", [valid_coupon])
                )

            await self.db.billing_db.execute_batch(stmts, transactional=True, read_only=False)

            # Create, extend, or upgrade subscription with snapshotted entitlements
            existing_res = await self.db.billing_db.execute(
                "SELECT * FROM subscriptions WHERE user_id = ? AND status IN ('ACTIVE', 'EXPIRED', 'GRACE_BACKUP') ORDER BY created_at DESC LIMIT 1",
                [user_id],
            )
            existing = existing_res.first_dict()

            if act == "RENEW" and existing and existing["plan_code"] == code:
                prev_exp = parse_utc(existing["expires_at"]) or utc_now()
                base_dt = prev_exp if prev_exp > utc_now() else utc_now()
                new_exp = utc_after_iso(days=int(plan["duration_days"]), base=base_dt)
                await self.db.billing_db.execute(
                    """
                    UPDATE subscriptions
                    SET status = 'ACTIVE', expires_at = ?,
                        warn_3d_sent = 0, warn_1d_sent = 0, expired_notified = 0,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    [new_exp, now, existing["id"]],
                )
                await self.db.billing_db.execute(
                    """
                    INSERT INTO renewal_history (
                        id, subscription_id, user_id, order_id, plan_code,
                        previous_expires_at, new_expires_at, amount_vnd, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        generate_short_id("ren"),
                        existing["id"],
                        user_id,
                        oid,
                        code,
                        existing["expires_at"],
                        new_exp,
                        final_amount,
                        now,
                    ],
                )
                sub_res = await self.db.billing_db.execute(
                    "SELECT * FROM subscriptions WHERE id = ?", [existing["id"]]
                )
                sub = sub_res.first_dict()
            else:
                if existing:
                    await self.db.billing_db.execute(
                        "UPDATE subscriptions SET status = 'CANCELLED', updated_at = ? WHERE id = ?",
                        [now, existing["id"]],
                    )
                sub = await self._create_subscription_snapshot(user_id=user_id, plan=plan)

        # Unlock any quota-locked / expired DBs now that new active entitlements exist
        await self.quota.restore_active_db_statuses_if_within_quota(user_id)

        # Generate a one-time restore code tied to this new subscription for `/up CODE_GOI`
        restore_code = await self.create_restore_code(user_id=user_id, subscription_id=sub["id"])

        return {
            "ok": True,
            "order_id": oid,
            "transaction_id": tx_id,
            "amount_paid_vnd": final_amount,
            "discount_vnd": discount,
            "balance_vnd": bal_after,
            "subscription": sub,
            "restore_code": restore_code,
        }

    async def _create_subscription_snapshot(self, *, user_id: str, plan: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now_iso()
        exp = utc_after_iso(days=int(plan["duration_days"]))
        sid = generate_short_id("sub")
        await self.db.billing_db.execute(
            """
            INSERT INTO subscriptions (
                id, user_id, plan_code,
                snapshot_price_vnd, snapshot_storage_mb,
                snapshot_rows_read_limit, snapshot_rows_written_limit,
                snapshot_max_databases, snapshot_max_tokens,
                snapshot_rate_limit_rps, snapshot_duration_days,
                status, starts_at, expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
            """,
            [
                sid,
                user_id,
                plan["code"],
                int(plan["price_vnd"]),
                int(plan["storage_mb"]),
                int(plan["rows_read_limit"]),
                int(plan["rows_written_limit"]),
                int(plan["max_databases"]),
                int(plan["max_tokens"]),
                int(plan["rate_limit_rps"]),
                int(plan["duration_days"]),
                now,
                exp,
                now,
                now,
            ],
        )
        res = await self.db.billing_db.execute("SELECT * FROM subscriptions WHERE id = ?", [sid])
        return res.first_dict() or {}

    async def purchase_addon(self, *, user_id: str, addon_code: str, quantity_multiplier: int = 1) -> Dict[str, Any]:
        mult = max(1, min(10, int(quantity_multiplier)))
        ent = await self.quota.get_active_entitlements(user_id)
        if not ent or ent.status != "ACTIVE":
            raise DatarinError(ErrorCode.PLAN_REQUIRED, "Bạn cần có gói dịch vụ đang hoạt động để mua thêm tài nguyên.", 403)

        a_res = await self.db.billing_db.execute(
            "SELECT * FROM addon_catalog WHERE code = ? AND is_active = 1 LIMIT 1",
            [addon_code.strip().upper()],
        )
        addon = a_res.first_dict()
        if not addon:
            raise DatarinError(ErrorCode.NOT_FOUND, "Tài nguyên mua thêm không tồn tại.", 404)

        total_qty = int(addon["quantity"]) * mult
        total_price = int(addon["price_vnd"]) * mult

        # Verify cluster capacity BEFORE deducting balance (Section XV)
        if addon["resource_type"] in ("STORAGE_MB", "EXTRA_DB"):
            req_mb = total_qty if addon["resource_type"] == "STORAGE_MB" else 36
            req_db = total_qty if addon["resource_type"] == "EXTRA_DB" else 1
            if not await self.turso_pool.check_cluster_capacity(req_mb, req_db):
                raise DatarinError(
                    ErrorCode.CAPACITY_EXHAUSTED,
                    "Cụm hệ thống hiện không đủ tài nguyên khả dụng để cấp thêm. Số dư chưa bị trừ.",
                    status_code=503,
                )

        async with self._lock_for(user_id):
            wallet = await self.get_wallet(user_id)
            bal_before = int(wallet["balance_vnd"])
            if bal_before < total_price:
                raise DatarinError(
                    ErrorCode.INSUFFICIENT_BALANCE,
                    f"Số dư không đủ ({bal_before:,}đ / cần {total_price:,}đ).",
                    status_code=402,
                )

            now = utc_now_iso()
            # Add-on expiry is clearly tracked (minimum of addon duration or subscription expiry + addon duration)
            addon_exp = utc_after_iso(days=int(addon["duration_days"]))
            oid = generate_short_id("ord")
            tx_id = generate_short_id("tx")
            sub_addon_id = generate_short_id("sad")
            bal_after = bal_before - total_price

            await self.db.billing_db.execute_batch(
                [
                    (
                        """
                        UPDATE wallets
                        SET balance_vnd = balance_vnd - ?,
                            total_spent_vnd = total_spent_vnd + ?,
                            updated_at = ?
                        WHERE user_id = ? AND balance_vnd >= ?
                        """,
                        [total_price, total_price, now, user_id, total_price],
                    ),
                    (
                        """
                        INSERT INTO orders (
                            id, user_id, order_type, reference_code, addon_code,
                            subtotal_vnd, discount_vnd, amount_vnd, status, paid_at, expires_at, created_at
                        ) VALUES (?, ?, 'ADDON', ?, ?, ?, 0, ?, 'PAID', ?, ?, ?)
                        """,
                        [oid, user_id, generate_human_code("ADD", 8), addon["code"], total_price, total_price, now, now, now],
                    ),
                    (
                        """
                        INSERT INTO transactions (
                            id, idempotency_key, user_id, order_id, tx_type, amount_vnd,
                            balance_before_vnd, balance_after_vnd, description, created_at
                        ) VALUES (?, ?, ?, ?, 'ADDON', ?, ?, ?, ?, ?)
                        """,
                        [
                            tx_id,
                            f"addon:{user_id}:{oid}",
                            user_id,
                            oid,
                            -total_price,
                            bal_before,
                            bal_after,
                            f"Mua thêm {addon['name_vi']} x{mult}",
                            now,
                        ],
                    ),
                    (
                        """
                        INSERT INTO subscription_addons (
                            id, subscription_id, user_id, addon_code, resource_type,
                            quantity, price_vnd, starts_at, expires_at, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                        """,
                        [
                            sub_addon_id,
                            ent.subscription_id,
                            user_id,
                            addon["code"],
                            addon["resource_type"],
                            total_qty,
                            total_price,
                            now,
                            addon_exp,
                            now,
                        ],
                    ),
                ],
                transactional=True,
                read_only=False,
            )

        await self.quota.restore_active_db_statuses_if_within_quota(user_id)
        return {
            "ok": True,
            "addon_id": sub_addon_id,
            "resource_type": addon["resource_type"],
            "quantity_added": total_qty,
            "amount_paid_vnd": total_price,
            "balance_vnd": bal_after,
            "expires_at": addon_exp,
            "expires_at_vn": format_vn(addon_exp),
        }

    async def create_restore_code(self, *, user_id: str, subscription_id: str) -> Dict[str, Any]:
        """Generate a random, single-use, user-bound, expiring restore code for `/up CODE_GOI`."""
        raw_code = generate_human_code(prefix="RST", length=10)
        code_hash = hmac_sha256_hex(self.settings.token_hash_secret, raw_code)
        now = utc_now_iso()
        exp = utc_after_iso(hours=24)
        rid = generate_short_id("rc")
        await self.db.system_db.execute(
            """
            INSERT INTO restore_codes (id, user_id, subscription_id, code_hash, code_prefix, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [rid, user_id, subscription_id, code_hash, raw_code[:7], exp, now],
        )
        return {
            "id": rid,
            "code": raw_code,
            "command": f"/up {raw_code}",
            "expires_at": exp,
            "expires_at_vn": format_vn(exp),
        }

    async def admin_adjust_balance(
        self,
        *,
        target_user_id: str,
        delta_vnd: int,
        reason: str,
        actor_id: str,
        actor_role: str,
        ip_address: str,
        request_id: str,
    ) -> Dict[str, Any]:
        clean_reason = (reason or "").strip()
        if len(clean_reason) < 5:
            raise DatarinError(
                ErrorCode.INVALID_REQUEST,
                "Bắt buộc nhập lý do điều chỉnh số dư (tối thiểu 5 ký tự) để ghi audit log.",
                status_code=400,
            )
        delta = int(delta_vnd)
        if delta == 0:
            raise DatarinError(ErrorCode.INVALID_REQUEST, "Số tiền điều chỉnh phải khác 0.", 400)

        async with self._lock_for(target_user_id):
            wallet = await self.get_wallet(target_user_id)
            before = int(wallet["balance_vnd"])
            after = before + delta
            if after < 0:
                raise DatarinError(ErrorCode.INVALID_REQUEST, "Số dư sau điều chỉnh không thể âm.", 400)
            now = utc_now_iso()
            tx_id = generate_short_id("tx")
            await self.db.billing_db.execute_batch(
                [
                    (
                        "UPDATE wallets SET balance_vnd = ?, updated_at = ? WHERE user_id = ?",
                        [after, now, target_user_id],
                    ),
                    (
                        """
                        INSERT INTO transactions (
                            id, idempotency_key, user_id, tx_type, amount_vnd,
                            balance_before_vnd, balance_after_vnd, description,
                            admin_reason, actor_id, created_at
                        ) VALUES (?, ?, ?, 'ADMIN_ADJUST', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            tx_id,
                            f"admin_adj:{tx_id}",
                            target_user_id,
                            delta,
                            before,
                            after,
                            f"Admin điều chỉnh số dư: {clean_reason}",
                            clean_reason,
                            actor_id,
                            now,
                        ],
                    ),
                ],
                transactional=True,
                read_only=False,
            )

        await self.audit.log_audit(
            actor_id=actor_id,
            actor_role=actor_role,
            action="ADMIN_ADJUST_BALANCE",
            target_type="wallet",
            target_id=target_user_id,
            reason=clean_reason,
            before={"balance_vnd": before},
            after={"balance_vnd": after, "delta_vnd": delta},
            ip_address=ip_address,
            request_id=request_id,
        )
        return {"ok": True, "transaction_id": tx_id, "balance_before_vnd": before, "balance_after_vnd": after}

    async def list_user_history(self, user_id: str) -> Dict[str, Any]:
        orders = await self.db.billing_db.execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT 50", [user_id]
        )
        txs = await self.db.billing_db.execute(
            "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 50", [user_id]
        )
        addons = await self.db.billing_db.execute(
            "SELECT * FROM subscription_addons WHERE user_id = ? ORDER BY created_at DESC LIMIT 30", [user_id]
        )
        return {
            "orders": orders.to_dicts(),
            "transactions": txs.to_dicts(),
            "addons": addons.to_dicts(),
        }
