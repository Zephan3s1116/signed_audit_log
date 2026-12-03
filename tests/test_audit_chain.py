import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from ledger.audit_chain import AuditChain


class TestAuditChain(unittest.TestCase):
    def test_valid_chain_and_tamper_detection(self):
        chain = AuditChain(ed25519.Ed25519PrivateKey.generate())
        chain.append("alice", "login")
        chain.append("bob", "read_secret")
        self.assertEqual(chain.verify(), (True, "Audit chain valid"))

        chain.entries[0]["action"] = "forged_login"
        ok, _ = chain.verify()
        self.assertFalse(ok)

    def test_save_and_load_json_verification(self):
        chain = AuditChain(ed25519.Ed25519PrivateKey.generate())
        chain.append("alice", "deploy_service")
        with tempfile.TemporaryDirectory() as tmp:
            log_file = str(Path(tmp) / "audit.json")
            chain.save_to_json(log_file)
            loaded = AuditChain.load_from_json(log_file)
            self.assertEqual(loaded.verify(), (True, "Audit chain valid"))


if __name__ == "__main__":
    unittest.main()
