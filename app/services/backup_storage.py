"""Streaming AES-256-GCM Backup Encryption & Encrypted Object Storage (S3/R2 + Local Vault).

Never loads large backup files (up to 1 GB+) into RAM:
- Encrypts/decrypts in 1 MiB authenticated AES-256-GCM frames with unique counter-derived nonces.
- Streams gzip compression & bounded anti-zip-bomb decompression directly to/from disk.
- Supports lightweight S3/Cloudflare R2 SigV4 uploads & downloads over shared httpx without boto3 bloat.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import logging
import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import quote, urlparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import Settings
from app.core.http_client import SharedHTTPClient
from app.errors import DatarinError, ErrorCode

logger = logging.getLogger("datarin.backup_storage")

STREAM_MAGIC = b"DRNBK1\x00\x01"  # 8-byte file header
FRAME_SIZE = 1024 * 1024        # 1 MiB plaintext per AES-GCM frame
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9/_\-\.]+$")


def validate_safe_object_key(key: str) -> str:
    """Anti path-traversal guard for backup filenames and storage object keys."""
    cleaned = (key or "").strip()
    if (
        not cleaned
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.startswith("\\")
        or "\\" in cleaned
        or not SAFE_KEY_RE.match(cleaned)
    ):
        raise DatarinError(
            ErrorCode.UNSAFE_ARCHIVE,
            "Tên tệp hoặc khóa lưu trữ backup chứa ký tự không an toàn (path traversal bị chặn).",
            status_code=400,
        )
    return cleaned


def _frame_nonce(nonce_prefix: bytes, frame_index: int) -> bytes:
    """Construct a unique 96-bit nonce (8-byte random prefix + 4-byte frame counter)."""
    return nonce_prefix + struct.pack(">I", frame_index)


def stream_compress_and_encrypt(
    src_sqlite_path: Path,
    dst_enc_path: Path,
    dek: bytes,
    aad_str: str,
) -> Tuple[int, int, str]:
    """Streaming gzip + chunked AES-256-GCM encryption.

    Returns (plain_size_bytes, encrypted_size_bytes, sha256_of_encrypted_hex).
    """
    plain_size = src_sqlite_path.stat().st_size
    aes = AESGCM(dek)
    nonce_prefix = os.urandom(8)
    aad_base = aad_str.encode("utf-8")
    hasher = hashlib.sha256()

    gz_temp = dst_enc_path.with_suffix(".gz.tmp")
    try:
        # Step A: stream compress source SQLite file -> temp gzip
        with src_sqlite_path.open("rb") as fin, gzip.open(gz_temp, "wb", compresslevel=6) as gzout:
            while True:
                chunk = fin.read(256 * 1024)
                if not chunk:
                    break
                gzout.write(chunk)

        # Step B: stream encrypt temp gzip -> framed AES-256-GCM file while computing SHA-256
        with gz_temp.open("rb") as fgz, dst_enc_path.open("wb") as fout:
            header = STREAM_MAGIC + nonce_prefix
            fout.write(header)
            hasher.update(header)

            frame_idx = 0
            while True:
                plain_frame = fgz.read(FRAME_SIZE)
                if not plain_frame:
                    break
                nonce = _frame_nonce(nonce_prefix, frame_idx)
                frame_aad = aad_base + struct.pack(">I", frame_idx)
                ct = aes.encrypt(nonce, plain_frame, frame_aad)
                len_prefix = struct.pack(">I", len(ct))
                fout.write(len_prefix)
                fout.write(ct)
                hasher.update(len_prefix)
                hasher.update(ct)
                frame_idx += 1

            # Terminal 0-length sentinel frame authenticated via frame_idx count
            end_marker = struct.pack(">I", 0)
            fout.write(end_marker)
            hasher.update(end_marker)

        enc_size = dst_enc_path.stat().st_size
        return plain_size, enc_size, hasher.hexdigest()
    finally:
        gz_temp.unlink(missing_ok=True)


def stream_decrypt_and_decompress(
    src_enc_path: Path,
    dst_sqlite_path: Path,
    dek: bytes,
    aad_str: str,
    *,
    expected_sha256: Optional[str] = None,
    max_decompressed_bytes: int = 256 * 1024 * 1024,
    max_expansion_ratio: float = 200.0,
) -> int:
    """Verify SHA-256, streaming-decrypt AES-256-GCM frames, and safely decompress with zip-bomb guard.

    Returns decompressed plaintext size in bytes.
    """
    enc_size = src_enc_path.stat().st_size
    if enc_size < len(STREAM_MAGIC) + 12:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị hỏng hoặc sai định dạng.", 400)

    # 1. Verify SHA-256 checksum first (detects any bit flip or tampering)
    if expected_sha256:
        hasher = hashlib.sha256()
        with src_enc_path.open("rb") as fh:
            while True:
                buf = fh.read(256 * 1024)
                if not buf:
                    break
                hasher.update(buf)
        if not hmac.compare_digest(hasher.hexdigest().lower(), expected_sha256.strip().lower()):
            raise DatarinError(
                ErrorCode.RESTORE_FAILED,
                "Kiểm tra SHA-256 thất bại: bản backup có dấu hiệu bị chỉnh sửa hoặc hư hỏng.",
                status_code=400,
            )

    aes = AESGCM(dek)
    aad_base = aad_str.encode("utf-8")
    gz_temp = dst_sqlite_path.with_suffix(".dec.gz.tmp")

    try:
        with src_enc_path.open("rb") as fin, gz_temp.open("wb") as fgz:
            magic = fin.read(len(STREAM_MAGIC))
            if magic != STREAM_MAGIC:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Định dạng tiêu đề tệp backup không hợp lệ.", 400)
            nonce_prefix = fin.read(8)
            if len(nonce_prefix) != 8:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị cắt cụt.", 400)

            frame_idx = 0
            saw_eof_sentinel = False
            while True:
                len_bytes = fin.read(4)
                if len(len_bytes) != 4:
                    raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị cắt cụt giữa chừng.", 400)
                ct_len = struct.unpack(">I", len_bytes)[0]
                if ct_len == 0:
                    saw_eof_sentinel = True
                    break
                if ct_len > FRAME_SIZE + 64:
                    raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Kích thước khung mã hóa bất thường.", 400)
                ct = fin.read(ct_len)
                if len(ct) != ct_len:
                    raise DatarinError(ErrorCode.RESTORE_FAILED, "Dữ liệu khung mã hóa không đầy đủ.", 400)
                nonce = _frame_nonce(nonce_prefix, frame_idx)
                frame_aad = aad_base + struct.pack(">I", frame_idx)
                try:
                    pt = aes.decrypt(nonce, ct, frame_aad)
                except Exception as exc:
                    raise DatarinError(
                        ErrorCode.RESTORE_FAILED,
                        "Giải mã AES-256-GCM thất bại (sai khóa hoặc dữ liệu bị can thiệp).",
                        status_code=400,
                    ) from exc
                fgz.write(pt)
                frame_idx += 1

            if not saw_eof_sentinel:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup thiếu dấu kết thúc hợp lệ.", 400)

        # 2. Anti-zip-bomb streaming decompression
        total_out = 0
        gz_size = max(1, gz_temp.stat().st_size)
        hard_cap = min(max_decompressed_bytes, int(gz_size * max_expansion_ratio) + 2 * 1024 * 1024)

        try:
            with gzip.open(gz_temp, "rb") as gzin, dst_sqlite_path.open("wb") as fout:
                while True:
                    chunk = gzin.read(256 * 1024)
                    if not chunk:
                        break
                    total_out += len(chunk)
                    if total_out > max_decompressed_bytes or total_out > hard_cap:
                        raise DatarinError(
                            ErrorCode.UNSAFE_ARCHIVE,
                            "Phát hiện tệp nén bất thường (zip bomb hoặc vượt quá dung lượng gói). Đã hủy giải nén.",
                            status_code=400,
                        )
                    fout.write(chunk)
        except DatarinError:
            raise
        except Exception as exc:
            raise DatarinError(
                ErrorCode.RESTORE_FAILED,
                "Giải nén tệp backup thất bại (gzip không hợp lệ).",
                status_code=400,
            ) from exc

        return total_out
    finally:
        gz_temp.unlink(missing_ok=True)


class BackupStorageBackend:
    """Stores encrypted backup blobs in S3-compatible storage (Cloudflare R2 / B2)
    or a local encrypted vault directory in dev/testing.
    """

    def __init__(self, settings: Settings, http_pool: SharedHTTPClient) -> None:
        self.settings = settings
        self.http_pool = http_pool

    @property
    def has_s3(self) -> bool:
        return bool(
            self.settings.backup_storage_endpoint
            and self.settings.backup_storage_access_key
            and self.settings.backup_storage_secret_key
            and self.settings.backup_storage_bucket
            and not self.settings.backup_storage_access_key.startswith("CHANGE_ME")
        )

    def _local_vault_root(self) -> Path:
        root = Path(self.settings.local_dev_sqlite_dir or "./local_data").resolve() / "encrypted_backups"
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _safe_local_path(self, object_key: str) -> Path:
        safe_key = validate_safe_object_key(object_key)
        root = self._local_vault_root()
        target = (root / safe_key).resolve()
        if root not in target.parents and target != root:
            raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Đường dẫn lưu trữ vượt phạm vi cho phép.", 400)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def _sign_s3_headers(self, method: str, object_key: str, payload_sha256: str) -> Tuple[str, dict]:
        endpoint = self.settings.backup_storage_endpoint.rstrip("/")
        bucket = self.settings.backup_storage_bucket
        region = self.settings.backup_storage_region or "auto"
        safe_key = validate_safe_object_key(object_key)
        url = f"{endpoint}/{bucket}/{quote(safe_key, safe='/')}"
        parsed = urlparse(url)

        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        canonical_headers = f"host:{parsed.netloc}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = "\n".join(
            [method, parsed.path, "", canonical_headers, signed_headers, payload_sha256]
        )
        scope = f"{date_stamp}/{region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        def _sign(k: bytes, m: str) -> bytes:
            return hmac.new(k, m.encode("utf-8"), hashlib.sha256).digest()

        k_date = _sign(("AWS4" + self.settings.backup_storage_secret_key).encode("utf-8"), date_stamp)
        k_region = _sign(k_date, region)
        k_service = _sign(k_region, "s3")
        k_signing = _sign(k_service, "aws4_request")
        sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        headers = {
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_sha256,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self.settings.backup_storage_access_key}/{scope}, "
                f"SignedHeaders={signed_headers}, Signature={sig}"
            ),
        }
        return url, headers

    async def put_file(self, object_key: str, src_path: Path, sha256_hex_val: str) -> str:
        safe_key = validate_safe_object_key(object_key)
        if self.has_s3:
            url, headers = self._sign_s3_headers("PUT", safe_key, "UNSIGNED-PAYLOAD")

            async def _file_iter():
                with src_path.open("rb") as fh:
                    while True:
                        chunk = fh.read(256 * 1024)
                        if not chunk:
                            break
                        yield chunk

            resp = await self.http_pool.client.put(url, headers=headers, content=_file_iter(), timeout=120.0)
            if resp.status_code not in (200, 201, 204):
                logger.error("S3 backup PUT failed status=%s", resp.status_code)
                raise DatarinError(ErrorCode.BACKUP_FAILED, "Không thể tải bản backup lên kho lưu trữ mã hóa.", 502)
            return "S3_R2"

        dst = self._safe_local_path(safe_key)
        with src_path.open("rb") as fin, dst.open("wb") as fout:
            while True:
                chunk = fin.read(256 * 1024)
                if not chunk:
                    break
                fout.write(chunk)
        return "LOCAL_ENCRYPTED_STORE"

    async def get_file_to_path(self, object_key: str, dst_path: Path) -> None:
        safe_key = validate_safe_object_key(object_key)
        if self.has_s3:
            empty_hash = hashlib.sha256(b"").hexdigest()
            url, headers = self._sign_s3_headers("GET", safe_key, empty_hash)
            async with self.http_pool.client.stream("GET", url, headers=headers, timeout=120.0) as resp:
                if resp.status_code != 200:
                    raise DatarinError(ErrorCode.RESTORE_FAILED, "Không tìm thấy tệp backup trên kho lưu trữ.", 404)
                with dst_path.open("wb") as fout:
                    async for chunk in resp.aiter_bytes(256 * 1024):
                        fout.write(chunk)
            return

        src = self._safe_local_path(safe_key)
        if not src.exists():
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Không tìm thấy tệp backup trong kho lưu trữ.", 404)
        with src.open("rb") as fin, dst_path.open("wb") as fout:
            while True:
                chunk = fin.read(256 * 1024)
                if not chunk:
                    break
                fout.write(chunk)
