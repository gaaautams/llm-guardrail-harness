"""Tamper-evident audit log: each record hash-chains to the previous one."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = "GENESIS"
        if self.path.exists() and self.path.stat().st_size:
            last = self.path.read_text().strip().splitlines()[-1]
            self._prev = json.loads(last)["hash"]

    def record(self, event: dict) -> dict:
        entry = {"ts": time.time(), "prev": self._prev, **event}
        payload = json.dumps(entry, sort_keys=True, default=str)
        entry["hash"] = hashlib.sha256(payload.encode()).hexdigest()
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
        self._prev = entry["hash"]
        return entry

    @staticmethod
    def verify(path: str | Path) -> bool:
        prev = "GENESIS"
        for line in Path(path).read_text().strip().splitlines():
            entry = json.loads(line)
            claimed = entry.pop("hash")
            if entry["prev"] != prev:
                return False
            payload = json.dumps(entry, sort_keys=True, default=str)
            if hashlib.sha256(payload.encode()).hexdigest() != claimed:
                return False
            prev = claimed
        return True
