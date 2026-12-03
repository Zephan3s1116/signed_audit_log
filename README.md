# Signed Audit Log Chain

A tamper-evident audit log in Python that links entries via SHA-256 hashes and signs each entry hash with Ed25519.

## Features
- Hash-chained log entries (prev_hash -> hash) to detect edits, deletions, or reordering
- Ed25519 digital signatures over each entry hash for attribution and integrity
- Chain verification reporting the exact failure reason on tampering

## Project Structure

```text
signed_audit_log/
├── ledger/
│   ├── __init__.py
│   └── audit_chain.py
├── tests/
│   └── test_audit_chain.py
├── demo.py
├── requirements.txt
└── README.md
```

## Setup & Run

```bash
pip install -r requirements.txt
python demo.py
python -m unittest discover -s tests
```

## Persistence & Public Key Export

Save and reload a signed chain from JSON while preserving the signer public key.
# Quick verification check
