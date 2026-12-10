"""Secret-scrubbing logging helpers.

Ensures API tokens, Turso credentials, Telegram tokens, encryption keys,
and Bearer headers never appear in plaintext logs.
"""

from __future__ import annotations

import logging
import re
from typing import Iterable, List

_TOKEN_PATTERNS = [
    re.compile(r"(db_live_[A-Za-z0-9_\-]{8,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9_\-\.]{10,})", re.IGNORECASE),
    re.compile(r"(bot[0-9]{6,}:[A-Za-z0-9_\-]{15,})"),
    re.compile(r"(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
    re.compile(r"(v1:[A-Za-z0-9_\-]+:[A-Za-z0-9_\-=]+:[A-Za-z0-9_\-=]+)"),
]


class SecretScrubber:
    def __init__(self, secret_values: Iterable[str] = ()) -> None:
        self._secrets: List[str] = [s for s in secret_values if s and len(s) >= 8]

    def update_secrets(self, secret_values: Iterable[str]) -> None:
        self._secrets = [s for s in secret_values if s and len(s) >= 8]

    def scrub(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self._secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        for pattern in _TOKEN_PATTERNS:
            out = pattern.sub("[REDACTED_TOKEN]", out)
        return out


class ScrubbingFilter(logging.Filter):
    def __init__(self, scrubber: SecretScrubber) -> None:
        super().__init__()
        self.scrubber = scrubber

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.scrubber.scrub(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    self.scrubber.scrub(str(a)) if isinstance(a, str) else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: self.scrubber.scrub(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_logging(scrubber: SecretScrubber, debug: bool = False) -> logging.Logger:
    logger = logging.getLogger("datarin")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        handler.addFilter(ScrubbingFilter(scrubber))
        logger.addHandler(handler)
    return logger
