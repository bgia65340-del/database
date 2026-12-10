"""Constant-RAM Streaming AES-256-GCM Chunked Backup Encryption & Signed Manifest Engine (DATARIN V1.1 NO-R2).

Zero Cloudflare R2 / S3 dependencies. Zero permanent Render disk storage.
- Compresses SQLite snapshots on-the-fly with streaming gzip (zlib wbits=31) -> zero intermediate .gz file.
- Encrypts in 1 MiB authenticated AES-256-GCM frames with unique counter-derived 96-bit nonces.
- Splits ciphertext into parts strictly <= 15 MB (15,728,640 bytes) — safely below Telegram Bot API's
  50 MB upload cap AND 20 MB getFile download cap.
- Emits each finished <= 15 MB part immediately via async callback so at most ONE temp part exists on disk at a time.
- Reassembles, verifies per-part & total SHA-256, decrypts across part boundaries, and decompresses with
  anti-zip-bomb streaming bounds in constant memory (~4-12 MB RAM even for 2 GB databases).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import struct
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.errors import DatarinError, ErrorCode

STREAM_MAGIC = b"DRNBK1\x00\x01"      # 8-byte encrypted stream magic header
FRAME_SIZE = 1024 * 1024            # 1 MiB plaintext per AES-256-GCM frame
READ_CHUNK = 256 * 1024             # 256 KiB streaming I/O block
HARD_MAX_PART_BYTES = 15 * 1024 * 1024  # 15 MB strict per-part ceiling (below Telegram 20 MB getFile limit)
MANIFEST_SCHEMA_VERSION = "datarin-telegram-manifest-v1.1"
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9/_\-\.]+$")


@dataclass
class EncryptedPartInfo:
    part_index: int
    size_bytes: int
    sha256: str


def validate_safe_object_key(key: str) -> str:
    """Anti path-traversal guard for backup filenames and identifiers."""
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
            "Tên tệp backup chứa ký tự không an toàn (path traversal bị chặn).",
            status_code=400,
        )
    return cleaned


def _frame_nonce(nonce_prefix: bytes, frame_index: int) -> bytes:
    """Construct a unique 96-bit nonce (8-byte random prefix + 4-byte frame counter)."""
    return nonce_prefix + struct.pack(">I", frame_index)


class _StreamingPartSplitter:
    """Splits a byte stream into ephemeral temp files each <= max_part_bytes and yields them to an async sink."""

    def __init__(
        self,
        *,
        prefix: str,
        max_part_bytes: int,
        on_part_ready: Callable[[int, Path, int, str], Awaitable[None]],
    ) -> None:
        if max_part_bytes <= 0 or max_part_bytes > HARD_MAX_PART_BYTES:
            max_part_bytes = HARD_MAX_PART_BYTES
        self.prefix = prefix
        self.max_part_bytes = max_part_bytes
        self.on_part_ready = on_part_ready

        self.total_bytes = 0
        self.total_hasher = hashlib.sha256()
        self.parts: List[EncryptedPartInfo] = []

        self._part_index = 0
        self._cur_path: Optional[Path] = None
        self._cur_fh = None
        self._cur_size = 0
        self._cur_hasher = None

    def _open_next_part(self) -> None:
        self._part_index += 1
        fd, pstr = tempfile.mkstemp(prefix=f"{self.prefix}_p{self._part_index:04d}_", suffix=".part")
        os.close(fd)
        self._cur_path = Path(pstr)
        self._cur_fh = self._cur_path.open("wb")
        self._cur_size = 0
        self._cur_hasher = hashlib.sha256()

    async def _flush_current_part(self) -> None:
        if self._cur_fh is None or self._cur_path is None:
            return
        fh = self._cur_fh
        path = self._cur_path
        size = self._cur_size
        digest = self._cur_hasher.hexdigest()
        part_idx = self._part_index

        self._cur_fh = None
        self._cur_path = None
        self._cur_size = 0
        self._cur_hasher = None
        fh.close()

        try:
            if size > 0:
                self.parts.append(EncryptedPartInfo(part_index=part_idx, size_bytes=size, sha256=digest))
                await self.on_part_ready(part_idx, path, size, digest)
        finally:
            path.unlink(missing_ok=True)

    async def write(self, data: bytes) -> None:
        if not data:
            return
        view = memoryview(data)
        offset = 0
        total_len = len(view)
        while offset < total_len:
            if self._cur_fh is None:
                self._open_next_part()
            space = self.max_part_bytes - self._cur_size
            if space <= 0:
                await self._flush_current_part()
                self._open_next_part()
                space = self.max_part_bytes
            take = min(space, total_len - offset)
            chunk = view[offset : offset + take]
            self._cur_fh.write(chunk)
            self._cur_hasher.update(chunk)
            self.total_hasher.update(chunk)
            self._cur_size += take
            self.total_bytes += take
            offset += take
            if self._cur_size >= self.max_part_bytes:
                await self._flush_current_part()

    async def finish(self) -> Tuple[int, str, List[EncryptedPartInfo]]:
        await self._flush_current_part()
        return self.total_bytes, self.total_hasher.hexdigest(), self.parts

    def abort_cleanup(self) -> None:
        if self._cur_fh is not None:
            try:
                self._cur_fh.close()
            except Exception:
                pass
            self._cur_fh = None
        if self._cur_path is not None:
            self._cur_path.unlink(missing_ok=True)
            self._cur_path = None


async def stream_compress_and_encrypt_to_parts(
    *,
    src_sqlite_path: Path,
    dek: bytes,
    aad_str: str,
    max_part_bytes: int,
    on_part_ready: Callable[[int, Path, int, str], Awaitable[None]],
    temp_prefix: str = "datarin_bkp",
) -> Tuple[int, int, str, List[EncryptedPartInfo]]:
    """Streaming gzip + framed AES-256-GCM encryption split directly into <= 15 MB parts.

    At most ONE temp part file exists on disk at any moment and memory stays constant (~4-12 MB)
    even for 1 GB and 2 GB SQLite databases.

    Returns (plain_size_bytes, encrypted_size_bytes, total_sha256_hex, parts_info).
    """
    plain_size = src_sqlite_path.stat().st_size
    aes = AESGCM(dek)
    nonce_prefix = os.urandom(8)
    aad_base = aad_str.encode("utf-8")

    splitter = _StreamingPartSplitter(
        prefix=temp_prefix,
        max_part_bytes=min(max_part_bytes, HARD_MAX_PART_BYTES),
        on_part_ready=on_part_ready,
    )

    compressor = zlib.compressobj(level=1, method=zlib.DEFLATED, wbits=16 + zlib.MAX_WBITS)
    gz_buf = bytearray()
    frame_idx = 0

    try:
        # Write 16-byte stream header
        await splitter.write(STREAM_MAGIC + nonce_prefix)

        async def _emit_frame(plain_frame: bytes) -> None:
            nonlocal frame_idx
            nonce = _frame_nonce(nonce_prefix, frame_idx)
            frame_aad = aad_base + struct.pack(">I", frame_idx)
            ct = aes.encrypt(nonce, plain_frame, frame_aad)
            await splitter.write(struct.pack(">I", len(ct)))
            await splitter.write(ct)
            frame_idx += 1

        with src_sqlite_path.open("rb") as fin:
            while True:
                raw = fin.read(READ_CHUNK)
                if not raw:
                    break
                comp = compressor.compress(raw)
                if comp:
                    gz_buf.extend(comp)
                    while len(gz_buf) >= FRAME_SIZE:
                        frame_bytes = bytes(gz_buf[:FRAME_SIZE])
                        del gz_buf[:FRAME_SIZE]
                        await _emit_frame(frame_bytes)

        tail = compressor.flush()
        if tail:
            gz_buf.extend(tail)
        while len(gz_buf) >= FRAME_SIZE:
            frame_bytes = bytes(gz_buf[:FRAME_SIZE])
            del gz_buf[:FRAME_SIZE]
            await _emit_frame(frame_bytes)
        if gz_buf:
            await _emit_frame(bytes(gz_buf))
            gz_buf.clear()

        # Terminal 0-length EOF sentinel frame
        await splitter.write(struct.pack(">I", 0))
        enc_bytes, total_sha256, parts = await splitter.finish()
        return plain_size, enc_bytes, total_sha256, parts
    except Exception:
        splitter.abort_cleanup()
        raise


class _AsyncBufferedByteReader:
    """Pull exact byte counts seamlessly across an async iterator of encrypted byte chunks."""

    def __init__(self, chunk_iter: AsyncIterator[bytes]) -> None:
        self._iter = chunk_iter
        self._buf = bytearray()
        self._eof = False
        self.total_hasher = hashlib.sha256()
        self.total_bytes = 0

    async def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n and not self._eof:
            try:
                nxt = await self._iter.__anext__()
                if nxt:
                    self._buf.extend(nxt)
                    self.total_hasher.update(nxt)
                    self.total_bytes += len(nxt)
            except StopAsyncIteration:
                self._eof = True
                break
        if len(self._buf) < n:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Luồng dữ liệu backup bị cắt cụt giữa chừng.", 400)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def drain_remaining(self) -> None:
        while not self._eof:
            try:
                nxt = await self._iter.__anext__()
                if nxt:
                    self.total_hasher.update(nxt)
                    self.total_bytes += len(nxt)
            except StopAsyncIteration:
                self._eof = True
                break


async def stream_decrypt_and_decompress_from_chunks(
    *,
    chunk_stream: AsyncIterator[bytes],
    dst_sqlite_path: Path,
    dek: bytes,
    aad_str: str,
    expected_total_sha256: Optional[str] = None,
    max_decompressed_bytes: int = 2 * 1024 * 1024 * 1024 + 64 * 1024 * 1024,
    max_expansion_ratio: float = 200.0,
) -> Tuple[int, str]:
    """Streaming AES-256-GCM decryption + anti-zip-bomb gunzip directly across multi-part chunks.

    Never stores the combined encrypted blob or intermediate .gz file on disk and keeps RAM constant!
    Returns (decompressed_size_bytes, computed_total_sha256_hex).
    """
    reader = _AsyncBufferedByteReader(chunk_stream)
    aes = AESGCM(dek)
    aad_base = aad_str.encode("utf-8")
    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)

    magic = await reader.read_exact(len(STREAM_MAGIC))
    if magic != STREAM_MAGIC:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Định dạng tiêu đề tệp backup không hợp lệ.", 400)
    nonce_prefix = await reader.read_exact(8)

    frame_idx = 0
    total_out = 0
    compressed_in = 0
    saw_eof = False

    with dst_sqlite_path.open("wb") as fout:
        while True:
            len_bytes = await reader.read_exact(4)
            ct_len = struct.unpack(">I", len_bytes)[0]
            if ct_len == 0:
                saw_eof = True
                break
            if ct_len > FRAME_SIZE + 64:
                raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Kích thước khung mã hóa bất thường.", 400)

            ct = await reader.read_exact(ct_len)
            nonce = _frame_nonce(nonce_prefix, frame_idx)
            frame_aad = aad_base + struct.pack(">I", frame_idx)
            try:
                gz_part = aes.decrypt(nonce, ct, frame_aad)
            except Exception as exc:
                raise DatarinError(
                    ErrorCode.RESTORE_FAILED,
                    "Giải mã AES-256-GCM thất bại (sai khóa hoặc dữ liệu đã bị chỉnh sửa).",
                    status_code=400,
                ) from exc

            compressed_in += len(gz_part)
            frame_idx += 1

            # Anti-zip-bomb streaming decompression bounded incrementally
            try:
                pending = gz_part
                while pending:
                    decompressed = decompressor.decompress(pending, READ_CHUNK)
                    pending = decompressor.unconsumed_tail
                    if decompressed:
                        total_out += len(decompressed)
                        # Enforce both absolute plan cap AND compression ratio guard
                        ratio_cap = int(max(compressed_in, 1) * max_expansion_ratio) + 4 * 1024 * 1024
                        if total_out > max_decompressed_bytes or total_out > ratio_cap:
                            raise DatarinError(
                                ErrorCode.UNSAFE_ARCHIVE,
                                "Phát hiện tệp nén bất thường (zip bomb hoặc vượt quá dung lượng gói). Đã hủy giải nén.",
                                status_code=400,
                            )
                        fout.write(decompressed)
            except DatarinError:
                raise
            except zlib.error as exc:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Giải nén tệp backup thất bại (gzip hỏng).", 400) from exc

        if not saw_eof:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup thiếu dấu kết thúc hợp lệ.", 400)

        try:
            tail = decompressor.flush()
            if tail:
                total_out += len(tail)
                if total_out > max_decompressed_bytes:
                    raise DatarinError(
                        ErrorCode.UNSAFE_ARCHIVE,
                        "Dung lượng giải nén vượt quá giới hạn cho phép.",
                        status_code=400,
                    )
                fout.write(tail)
        except DatarinError:
            raise
        except zlib.error as exc:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Dữ liệu gzip kết thúc không hợp lệ.", 400) from exc

    await reader.drain_remaining()
    computed_sha256 = reader.total_hasher.hexdigest()
    if expected_total_sha256 and not hmac.compare_digest(
        computed_sha256.lower(), expected_total_sha256.strip().lower()
    ):
        raise DatarinError(
            ErrorCode.RESTORE_FAILED,
            "Kiểm tra SHA-256 tổng thất bại: bản backup có dấu hiệu bị chỉnh sửa hoặc thiếu phần.",
            status_code=400,
        )
    return total_out, computed_sha256


# ---- Synchronous single-file wrappers (used by tampering/zip-bomb unit tests & local verification) ----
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
    """Single-file synchronous wrapper over the exact streaming AES-256-GCM + anti-zip-bomb engine."""
    enc_size = src_enc_path.stat().st_size
    if enc_size < len(STREAM_MAGIC) + 12:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị hỏng hoặc sai định dạng.", 400)

    if expected_sha256:
        h = hashlib.sha256()
        with src_enc_path.open("rb") as fh:
            while True:
                b = fh.read(READ_CHUNK)
                if not b:
                    break
                h.update(b)
        if not hmac.compare_digest(h.hexdigest().lower(), expected_sha256.strip().lower()):
            raise DatarinError(
                ErrorCode.RESTORE_FAILED,
                "Kiểm tra SHA-256 thất bại: bản backup có dấu hiệu bị chỉnh sửa hoặc hư hỏng.",
                status_code=400,
            )

    aes = AESGCM(dek)
    aad_base = aad_str.encode("utf-8")
    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    total_out = 0
    compressed_in = 0

    with src_enc_path.open("rb") as fin, dst_sqlite_path.open("wb") as fout:
        if fin.read(len(STREAM_MAGIC)) != STREAM_MAGIC:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Định dạng tiêu đề tệp backup không hợp lệ.", 400)
        nonce_prefix = fin.read(8)
        if len(nonce_prefix) != 8:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị cắt cụt.", 400)

        frame_idx = 0
        saw_eof = False
        while True:
            len_bytes = fin.read(4)
            if len(len_bytes) != 4:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup bị cắt cụt giữa chừng.", 400)
            ct_len = struct.unpack(">I", len_bytes)[0]
            if ct_len == 0:
                saw_eof = True
                break
            if ct_len > FRAME_SIZE + 64:
                raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Kích thước khung mã hóa bất thường.", 400)
            ct = fin.read(ct_len)
            if len(ct) != ct_len:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Dữ liệu khung mã hóa không đầy đủ.", 400)
            nonce = _frame_nonce(nonce_prefix, frame_idx)
            frame_aad = aad_base + struct.pack(">I", frame_idx)
            try:
                gz_part = aes.decrypt(nonce, ct, frame_aad)
            except Exception as exc:
                raise DatarinError(
                    ErrorCode.RESTORE_FAILED,
                    "Giải mã AES-256-GCM thất bại (sai khóa hoặc dữ liệu bị can thiệp).",
                    status_code=400,
                ) from exc
            compressed_in += len(gz_part)
            frame_idx += 1

            try:
                pending = gz_part
                while pending:
                    dec = decompressor.decompress(pending, READ_CHUNK)
                    pending = decompressor.unconsumed_tail
                    if dec:
                        total_out += len(dec)
                        ratio_cap = int(max(compressed_in, 1) * max_expansion_ratio) + 2 * 1024 * 1024
                        if total_out > max_decompressed_bytes or total_out > ratio_cap:
                            raise DatarinError(
                                ErrorCode.UNSAFE_ARCHIVE,
                                "Phát hiện tệp nén bất thường (zip bomb hoặc vượt quá dung lượng gói). Đã hủy giải nén.",
                                status_code=400,
                            )
                        fout.write(dec)
            except DatarinError:
                raise
            except zlib.error as exc:
                raise DatarinError(ErrorCode.RESTORE_FAILED, "Giải nén tệp backup thất bại.", 400) from exc

        if not saw_eof:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp backup thiếu dấu kết thúc hợp lệ.", 400)
        tail = decompressor.flush()
        if tail:
            total_out += len(tail)
            if total_out > max_decompressed_bytes:
                raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Dung lượng giải nén vượt giới hạn.", 400)
            fout.write(tail)

    return total_out


# ---- Signed Telegram Backup Manifest Builder & Verifier ----
def _manifest_canonical_bytes(manifest_body: Dict[str, Any]) -> bytes:
    cleaned = {k: v for k, v in manifest_body.items() if k != "signature_hmac"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_signed_manifest(
    *,
    signing_secret: str,
    backup_id: str,
    db_id: str,
    db_name: str,
    user_id_hash: str,
    created_at_utc: str,
    plain_size_bytes: int,
    encrypted_size_bytes: int,
    total_sha256: str,
    max_part_bytes: int,
    parts: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], bytes, str]:
    """Build a tamper-evident JSON manifest governing all <= 15 MB Telegram backup parts."""
    manifest: Dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "backup_id": backup_id,
        "db_id": db_id,
        "db_name": db_name,
        "owner_hash": user_id_hash,
        "created_at_utc": created_at_utc,
        "encryption": "AES-256-GCM-STREAM-1MB",
        "compression": "gzip",
        "plain_size_bytes": int(plain_size_bytes),
        "encrypted_size_bytes": int(encrypted_size_bytes),
        "total_sha256": total_sha256,
        "max_part_bytes": int(max_part_bytes),
        "total_parts": len(parts),
        "parts": parts,
        "durability_notice": (
            "Telegram la kenh van chuyen & luu tru tam thoi, KHONG phai kho backup co do ben duoc dam bao. "
            "Khach hang nen tai ban sao luu ve thiet bi ca nhan de luu giu doc lap."
        ),
    }
    sig = hmac.new(
        signing_secret.encode("utf-8"),
        _manifest_canonical_bytes(manifest),
        hashlib.sha256,
    ).hexdigest()
    manifest["signature_hmac"] = sig
    raw_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
    return manifest, raw_bytes, hashlib.sha256(raw_bytes).hexdigest()


def verify_signed_manifest(
    raw_bytes: bytes,
    *,
    signing_secret: str,
    expected_backup_id: Optional[str] = None,
    expected_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate manifest checksum, HMAC signature, sequential part ordering, and <= 15 MB bounds."""
    if expected_manifest_sha256:
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha.lower(), expected_manifest_sha256.strip().lower()):
            raise DatarinError(
                ErrorCode.RESTORE_FAILED,
                "SHA-256 của tệp manifest không khớp (nghi ngờ bị chỉnh sửa).",
                status_code=400,
            )
    try:
        manifest = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp manifest JSON không hợp lệ.", 400) from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Phiên bản tệp manifest không được hỗ trợ.", 400)

    provided_sig = str(manifest.get("signature_hmac") or "")
    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        _manifest_canonical_bytes(manifest),
        hashlib.sha256,
    ).hexdigest()
    if not provided_sig or not hmac.compare_digest(provided_sig, expected_sig):
        raise DatarinError(
            ErrorCode.RESTORE_FAILED,
            "Chữ ký xác thực tệp manifest không hợp lệ (tệp giả mạo hoặc bị sửa đổi).",
            status_code=400,
        )

    if expected_backup_id and manifest.get("backup_id") != expected_backup_id:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Tệp manifest không khớp backup_id.", 400)

    parts = manifest.get("parts")
    total_parts = int(manifest.get("total_parts") or 0)
    if not isinstance(parts, list) or total_parts < 1 or len(parts) != total_parts:
        raise DatarinError(ErrorCode.RESTORE_FAILED, "Danh sách phần backup trong manifest không đầy đủ.", 400)

    for idx, p in enumerate(parts, start=1):
        if int(p.get("part_index") or 0) != idx:
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Thứ tự các phần backup trong manifest bị sai lệch.", 400)
        sz = int(p.get("size_bytes") or 0)
        if sz <= 0 or sz > HARD_MAX_PART_BYTES:
            raise DatarinError(ErrorCode.UNSAFE_ARCHIVE, "Kích thước phần backup vượt ngưỡng 15 MB hợp lệ.", 400)
        if not p.get("telegram_file_id") or not p.get("sha256"):
            raise DatarinError(ErrorCode.RESTORE_FAILED, "Thiếu telegram_file_id hoặc checksum trong manifest.", 400)

    return manifest
