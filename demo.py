from cryptography.hazmat.primitives.asymmetric import ed25519
from ledger.audit_chain import AuditChain


def main():
    signer_key = ed25519.Ed25519PrivateKey.generate()
    chain = AuditChain(signer_key)
    chain.append("alice", "login_success")
    chain.append("alice", "rotated_api_key")
    chain.append("bob", "downloaded_report")
    print("Initial verification:", chain.verify())
    chain.entries[1]["action"] = "granted_admin_access"
    print("After tampering:", chain.verify())


if __name__ == "__main__":
    main()
