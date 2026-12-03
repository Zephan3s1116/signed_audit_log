import unittest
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


if __name__ == "__main__":
    unittest.main()
