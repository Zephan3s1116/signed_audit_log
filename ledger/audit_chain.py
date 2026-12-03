import hashlib
import json
import base64
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class AuditChain:
    def __init__(self, private_key: ed25519.Ed25519PrivateKey):
        self.private_key = private_key
        self.public_key = private_key.public_key()
        self.entries: list[dict] = []

    @staticmethod
    def _hash_payload(payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def append(self, actor: str, action: str) -> dict:
        prev_hash = self.entries[-1]["hash"] if self.entries else "GENESIS"
        body = {
            "index": len(self.entries),
            "timestamp": int(time.time()),
            "actor": actor,
            "action": action,
            "prev_hash": prev_hash,
        }
        entry_hash = self._hash_payload(body)
        signature = base64.b64encode(self.private_key.sign(entry_hash.encode())).decode()
        record = {**body, "hash": entry_hash, "signature": signature}
        self.entries.append(record)
        return record

    def verify(self) -> tuple[bool, str]:
        expected_prev = "GENESIS"
        for idx, item in enumerate(self.entries):
            if item["index"] != idx:
                return False, f"Index mismatch at {idx}"
            if item["prev_hash"] != expected_prev:
                return False, f"Broken hash link at entry {idx}"

            body = {
                "index": item["index"],
                "timestamp": item["timestamp"],
                "actor": item["actor"],
                "action": item["action"],
                "prev_hash": item["prev_hash"],
            }
            recomputed_hash = self._hash_payload(body)
            if recomputed_hash != item["hash"]:
                return False, f"Modified entry payload at {idx}"

            try:
                sig_bytes = base64.b64decode(item["signature"].encode(), validate=True)
                self.public_key.verify(sig_bytes, item["hash"].encode())
            except Exception:
                return False, f"Invalid signature at {idx}"

            expected_prev = item["hash"]

        return True, "Audit chain valid"

    def export_public_key_pem(self) -> str:
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pem.decode("utf-8")

    def save_to_json(self, file_path: str):
        data = {
            "public_key_pem": self.export_public_key_pem(),
            "entries": self.entries,
        }
        Path(file_path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load_from_json(cls, file_path: str, private_key: ed25519.Ed25519PrivateKey | None = None):
        raw = json.loads(Path(file_path).read_text(encoding="utf-8"))
        dummy_key = private_key or ed25519.Ed25519PrivateKey.generate()
        chain = cls(dummy_key)
        if private_key is None:
            chain.public_key = serialization.load_pem_public_key(raw["public_key_pem"].encode("utf-8"))
        chain.entries = raw["entries"]
        return chain
