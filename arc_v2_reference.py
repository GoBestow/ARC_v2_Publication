#!/usr/bin/env python3
"""
Reference Implementation for ARC v2.0 – Defensive Publication (CC0 1.0)

ARC v2.0 Reference Implementation

Anchored Retention Checkpoint (ARC) Protocol
Cryptographic primitive for verifiable log pruning

This implementation verifies against the test vectors in the ARC v2.0 specification.
All algorithms are compliant with the defensive publication.

License: CC0 1.0 Universal (Public Domain)
"""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Optional, Tuple, Any
from dataclasses import dataclass

# =============================================================================
# CONSTANTS
# =============================================================================

GENESIS = "0" * 64  # 64 ASCII zeros
LEAF_PREFIX = b'\x00'
NODE_PREFIX = b'\x01'
ARC_VERSION = "2.0"

# =============================================================================
# UTILITY FUNCTIONS
# =============================================================================

def canon(obj: dict) -> str:
    """
    RFC 8785 JCS canonicalization (simplified implementation).
    
    - Keys sorted lexicographically
    - No insignificant whitespace
    - Numbers in shortest form
    """
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


def decode_hex(hex_str: str) -> bytes:
    """Convert 64-character hex string to 32 bytes."""
    if len(hex_str) != 64:
        raise ValueError(f"Expected 64 hex chars, got {len(hex_str)}")
    return bytes.fromhex(hex_str)


def sha256_hex(data: bytes) -> str:
    """SHA-256 hash returning lowercase hex string."""
    return hashlib.sha256(data).hexdigest()


# =============================================================================
# ENTRY OPERATIONS
# =============================================================================

def entry_hash(payload: dict, prev_hash: str) -> str:
    """
    Compute entry hash per ARC v2.0 specification.
    
    hash = SHA256(CANON(payload) || decode_hex(prev_hash))
    
    Args:
        payload: Entry payload object (will be canonicalized)
        prev_hash: Previous entry hash (64 hex chars) or GENESIS
        
    Returns:
        64-character lowercase hex hash
    """
    canonical_bytes = canon(payload).encode('utf-8')
    prev_bytes = decode_hex(prev_hash)
    return sha256_hex(canonical_bytes + prev_bytes)


def verify_entry(entry: dict) -> Tuple[bool, str]:
    """
    Verify a single entry's hash is correctly computed.
    
    Args:
        entry: Entry dict with 'payload', 'prev_hash', 'hash' fields
        
    Returns:
        (valid, error_message) tuple
    """
    expected = entry_hash(entry['payload'], entry['prev_hash'])
    if entry['hash'] != expected:
        return False, f"Hash mismatch: expected {expected}, got {entry['hash']}"
    return True, ""


# =============================================================================
# DOMAIN-SEPARATED MERKLE TREE
# =============================================================================

def leaf_hash(entry_hash_hex: str) -> str:
    """
    Compute domain-separated leaf hash.
    
    leaf_hash = SHA256(0x00 || entry_hash_bytes)
    
    Args:
        entry_hash_hex: Entry hash as 64 hex chars
        
    Returns:
        64-character lowercase hex hash
    """
    return sha256_hex(LEAF_PREFIX + decode_hex(entry_hash_hex))


def node_hash(left_hex: str, right_hex: str) -> str:
    """
    Compute domain-separated internal node hash.
    
    node_hash = SHA256(0x01 || left_bytes || right_bytes)
    
    Args:
        left_hex: Left child hash as 64 hex chars
        right_hex: Right child hash as 64 hex chars
        
    Returns:
        64-character lowercase hex hash
    """
    return sha256_hex(NODE_PREFIX + decode_hex(left_hex) + decode_hex(right_hex))


def build_merkle_root(entry_hashes: List[str]) -> str:
    """
    Build domain-separated Merkle root from entry hashes.
    
    Algorithm:
    1. Create leaf hashes with 0x00 prefix
    2. Pad to power of 2 by duplicating last leaf
    3. Build tree bottom-up with 0x01 prefix for nodes
    
    Args:
        entry_hashes: List of entry hashes (64 hex chars each)
        
    Returns:
        Merkle root as 64-character lowercase hex
    """
    if not entry_hashes:
        raise ValueError("Cannot build Merkle root from empty list")
    
    # Step 1: Create leaf hashes with domain separation
    leaves = [leaf_hash(h) for h in entry_hashes]
    
    # Step 2: Pad to power of 2
    while len(leaves) & (len(leaves) - 1) != 0:
        leaves.append(leaves[-1])
    
    # Step 3: Build tree bottom-up
    while len(leaves) > 1:
        next_level = []
        for i in range(0, len(leaves), 2):
            next_level.append(node_hash(leaves[i], leaves[i + 1]))
        leaves = next_level
    
    return leaves[0]


def generate_merkle_proof(index: int, entry_hashes: List[str]) -> List[Dict[str, str]]:
    """
    Generate Merkle proof for entry at given index.
    
    Args:
        index: 0-based index of entry in entry_hashes list
        entry_hashes: List of all entry hashes
        
    Returns:
        List of proof steps, each with 'hash' and 'position' ('left' or 'right')
    """
    if index < 0 or index >= len(entry_hashes):
        raise ValueError(f"Index {index} out of range [0, {len(entry_hashes)})")
    
    # Create leaf hashes
    leaves = [leaf_hash(h) for h in entry_hashes]
    original_count = len(leaves)
    
    # Pad to power of 2
    while len(leaves) & (len(leaves) - 1) != 0:
        leaves.append(leaves[-1])
    
    proof = []
    current_index = index
    current_level = leaves
    
    while len(current_level) > 1:
        # Determine sibling
        if current_index % 2 == 0:
            sibling_index = current_index + 1
            position = "right"
        else:
            sibling_index = current_index - 1
            position = "left"
        
        proof.append({
            "hash": current_level[sibling_index],
            "position": position
        })
        
        # Move to parent level
        current_index //= 2
        next_level = []
        for i in range(0, len(current_level), 2):
            next_level.append(node_hash(current_level[i], current_level[i + 1]))
        current_level = next_level
    
    return proof


def verify_merkle_proof(
    entry_hash_hex: str,
    proof: List[Dict[str, str]],
    expected_root: str
) -> bool:
    """
    Verify Merkle proof for an entry.
    
    Args:
        entry_hash_hex: The entry hash to prove existence of
        proof: List of proof steps from generate_merkle_proof
        expected_root: Expected Merkle root
        
    Returns:
        True if proof is valid
    """
    current = leaf_hash(entry_hash_hex)
    
    for step in proof:
        if step["position"] == "left":
            current = node_hash(step["hash"], current)
        else:
            current = node_hash(current, step["hash"])
    
    return current == expected_root


# =============================================================================
# CHAIN VERIFICATION
# =============================================================================

def verify_chain(entries: List[dict]) -> Tuple[bool, str]:
    """
    Verify a hash chain without ARCs.
    
    Args:
        entries: List of entry dicts, each with 'payload', 'prev_hash', 'hash'
        
    Returns:
        (valid, error_message) tuple
    """
    if not entries:
        return True, ""
    
    # First entry must reference GENESIS
    if entries[0]['prev_hash'] != GENESIS:
        return False, "First entry must reference GENESIS"
    
    for i, entry in enumerate(entries):
        # Verify entry hash
        expected = entry_hash(entry['payload'], entry['prev_hash'])
        if entry['hash'] != expected:
            return False, f"Hash mismatch at entry {i + 1}"
        
        # Verify linkage (except first entry)
        if i > 0 and entry['prev_hash'] != entries[i - 1]['hash']:
            return False, f"Linkage break at entry {i + 1}"
    
    return True, ""


# =============================================================================
# ARC CREATION
# =============================================================================

def create_arc(
    chain_id: str,
    device_id: str,
    key_id: str,
    seq_start: int,
    seq_end: int,
    entry_hashes: List[str],
    entry_timestamps: List[str],
    prev_hash: str,
    arc_sequence: int,
    policy: dict,
    created_at: Optional[str] = None
) -> dict:
    """
    Create an ARC object (unsigned).
    
    Args:
        chain_id: Chain identifier
        device_id: Device identifier
        key_id: Signing key identifier
        seq_start: First sequence in range (1-indexed)
        seq_end: Last sequence in range (inclusive)
        entry_hashes: List of entry hashes in range
        entry_timestamps: List of entry timestamps
        prev_hash: Hash of entry before range (or GENESIS)
        arc_sequence: Monotonic sequence number
        policy: Policy object
        created_at: Optional timestamp (defaults to now)
        
    Returns:
        ARC object dict (without signature)
    """
    if seq_start < 1:
        raise ValueError("seq_start must be >= 1")
    if seq_end < seq_start:
        raise ValueError("seq_end must be >= seq_start")
    if len(entry_hashes) != (seq_end - seq_start + 1):
        raise ValueError("entry_hashes length must match range")
    
    merkle_root = build_merkle_root(entry_hashes)
    
    if created_at is None:
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    
    arc = {
        "arc_version": ARC_VERSION,
        "arc_id": str(uuid.uuid4()),
        "arc_type": "PRUNE",
        "arc_sequence": arc_sequence,
        "created_at": created_at,
        "device_id": device_id,
        "chain_id": chain_id,
        "seq_start": seq_start,
        "seq_end": seq_end,
        "entry_count": seq_end - seq_start + 1,
        "prev_hash": prev_hash,
        "boundary_hash": entry_hashes[-1],
        "merkle_root": merkle_root,
        "first_entry_hash": entry_hashes[0],
        "first_entry_timestamp": entry_timestamps[0],
        "last_entry_timestamp": entry_timestamps[-1],
        "hash_algorithm": "SHA-256",
        "signature_algorithm": "Ed25519",
        "merkle_domain_separation": True,
        "policy": policy,
        "key_id": key_id
    }
    
    return arc


def get_arc_canonical_bytes(arc: dict) -> bytes:
    """
    Get canonical bytes for ARC signing.
    
    The signature field is excluded from canonicalization.
    
    Args:
        arc: ARC object dict
        
    Returns:
        UTF-8 bytes of canonical JSON
    """
    arc_copy = {k: v for k, v in arc.items() if k != 'signature'}
    return canon(arc_copy).encode('utf-8')


# =============================================================================
# ARC VERIFICATION
# =============================================================================

@dataclass
class VerificationResult:
    valid: bool
    errors: List[str]
    warnings: List[str]


def verify_arc_structure(arc: dict) -> VerificationResult:
    """
    Verify ARC internal consistency (without signature or chain context).
    
    Args:
        arc: ARC object dict
        
    Returns:
        VerificationResult with valid flag, errors, and warnings
    """
    errors = []
    warnings = []
    
    # Version check
    if arc.get('arc_version') != ARC_VERSION:
        errors.append(f"Unsupported version: {arc.get('arc_version')}")
    
    # Domain separation check
    if arc.get('merkle_domain_separation') != True:
        errors.append("merkle_domain_separation must be true")
    
    # Range consistency
    if arc.get('seq_end', 0) < arc.get('seq_start', 0):
        errors.append("seq_end < seq_start")
    
    expected_count = arc.get('seq_end', 0) - arc.get('seq_start', 0) + 1
    if arc.get('entry_count') != expected_count:
        errors.append(f"entry_count mismatch: expected {expected_count}")
    
    # Timestamp ordering
    first_ts = arc.get('first_entry_timestamp', '')
    last_ts = arc.get('last_entry_timestamp', '')
    created_ts = arc.get('created_at', '')
    
    if first_ts > last_ts:
        errors.append("first_entry_timestamp > last_entry_timestamp")
    
    if created_ts < last_ts:
        errors.append("created_at < last_entry_timestamp")
    
    # Hash format validation
    for field in ['prev_hash', 'boundary_hash', 'merkle_root', 'first_entry_hash']:
        value = arc.get(field, '')
        if len(value) != 64:
            errors.append(f"{field} must be 64 hex chars, got {len(value)}")
    
    return VerificationResult(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings
    )


# =============================================================================
# TEST VECTOR VERIFICATION
# =============================================================================

def verify_test_vectors() -> bool:
    """
    Verify all test vectors from ARC v2.0 specification Appendix B.
    
    Returns:
        True if all vectors pass
    """
    print("=" * 70)
    print("ARC v2.0 TEST VECTOR VERIFICATION")
    print("=" * 70)
    
    # Test data
    payloads = [
        {"seq": 1, "timestamp": "2025-11-01T00:00:00Z", "type": "measurement", "unit": "celsius", "value": 42.5},
        {"seq": 2, "timestamp": "2025-11-01T00:01:00Z", "type": "measurement", "unit": "celsius", "value": 43.1},
        {"seq": 3, "timestamp": "2025-11-01T00:02:00Z", "type": "measurement", "unit": "celsius", "value": 42.8},
        {"seq": 4, "timestamp": "2025-11-01T00:03:00Z", "type": "measurement", "unit": "celsius", "value": 43.0},
    ]
    
    expected_hashes = [
        "477efdb431ecac11d9877ab0328a6fa03b669fa1309bbdb5bce8f594470ea8e4",
        "b110c1cab0924e0d7e128f879acea9bbef492ba86ede4375f8e8ccf87cec8f9e",
        "09b9778bba433a7b9bc415feabac64e59c8b96ca1a77964afc4fbf7a1dead2c2",
        "bda36cc6985fedbdbf6e51390f6638bbc733fb0691b17c27d70e5a3e224c8374",
    ]
    
    expected_root = "eabd8c637e7c91517b3869b758d3211112edf3532650a09eab9a5749687d4ad0"
    
    all_pass = True
    
    # Verify entry hashes
    print("\n1. Entry Hash Verification")
    computed_hashes = []
    prev = GENESIS
    for i, payload in enumerate(payloads):
        h = entry_hash(payload, prev)
        computed_hashes.append(h)
        match = h == expected_hashes[i]
        status = "✓" if match else "✗"
        print(f"   E[{i+1}]: {status} {h[:32]}...")
        if not match:
            all_pass = False
            print(f"        Expected: {expected_hashes[i][:32]}...")
        prev = h
    
    # Verify Merkle root
    print("\n2. Merkle Root Verification")
    computed_root = build_merkle_root(computed_hashes)
    root_match = computed_root == expected_root
    status = "✓" if root_match else "✗"
    print(f"   ROOT: {status} {computed_root}")
    if not root_match:
        all_pass = False
        print(f"   Expected: {expected_root}")
    
    # Verify Merkle proof
    print("\n3. Merkle Proof Verification (E[2])")
    proof = generate_merkle_proof(1, computed_hashes)
    proof_valid = verify_merkle_proof(computed_hashes[1], proof, computed_root)
    status = "✓" if proof_valid else "✗"
    print(f"   Proof valid: {status}")
    if not proof_valid:
        all_pass = False
    
    # Verify ARC creation
    print("\n4. ARC Creation Verification")
    arc = create_arc(
        chain_id="test-chain-001",
        device_id="test-device-001",
        key_id="test-key-001",
        seq_start=1,
        seq_end=4,
        entry_hashes=computed_hashes,
        entry_timestamps=[p["timestamp"] for p in payloads],
        prev_hash=GENESIS,
        arc_sequence=1,
        policy={
            "policy_id": "TEST-POLICY-001",
            "policy_version": "1.0",
            "justification_code": "RETENTION_EXPIRED",
            "retention_days": 30
        },
        created_at="2025-12-01T10:00:00Z"
    )
    
    arc_result = verify_arc_structure(arc)
    status = "✓" if arc_result.valid else "✗"
    print(f"   ARC structure: {status}")
    if not arc_result.valid:
        all_pass = False
        for err in arc_result.errors:
            print(f"      Error: {err}")
    
    # Summary
    print("\n" + "=" * 70)
    if all_pass:
        print("✓ ALL TEST VECTORS VERIFIED SUCCESSFULLY")
    else:
        print("✗ SOME VERIFICATIONS FAILED")
    print("=" * 70)
    
    return all_pass


# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    import sys
    success = verify_test_vectors()
    sys.exit(0 if success else 1)
