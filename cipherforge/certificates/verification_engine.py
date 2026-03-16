import json
import random
from datetime import datetime
from typing import Any, Dict

from cipherforge.utils.hashing import sha256_json


def create_audit_signature(payload: Dict[str, Any]) -> Dict[str, Any]:
    content_hash = sha256_json(payload)
    block = {
        "timestamp": datetime.utcnow().isoformat(),
        "certificate_content_hash": content_hash,
        "previous_block_hash": "0" * 64,
        "nonce": random.SystemRandom().randint(0, 1_000_000_000),
    }
    block_signature = sha256_json(block)
    return {
        "content_hash": content_hash,
        "block_data": block,
        "block_signature": block_signature,
    }


def verify_proof(verification_data: Dict[str, Any]) -> bool:
    proof = verification_data.get("cryptographicProof", {})
    block_data = proof.get("block_data", {})
    blockhash = proof.get("blockhash", "")
    if not block_data or not blockhash:
        return False
    return sha256_json(block_data) == blockhash


def serialize_proof(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))
