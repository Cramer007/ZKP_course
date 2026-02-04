"""
Secure Exponential ElGamal Implementation.
Handles homomorphic encryption for small integer spaces.
"""

import math
from secrets import randbelow
from typing import Tuple, Dict, Optional

# Imports from the local group module
from group import BASE_POINT as BASE_PT, CURVE_ORDER as ORDER, INF_POINT as IDENTITY, point_to_bytes as group_element_to_bytes

def generate_keypair() -> Tuple[int, object]:
    """
    Creates a new private/public key pair.
    pk = sk * G
    """
    # Secret key in range [1, q-1]
    priv_key = randbelow(ORDER - 1) + 1
    pub_key = priv_key * BASE_PT
    return priv_key, pub_key

def create_encryption(target_pk, val: int) -> Tuple[Tuple[object, object], int]:
    """
    Encrypts a message using additive ElGamal.
    Resulting ciphertext (A, B) allows for homomorphic addition.
    """
    # Validation of message size according to project specs
    if not (0 <= val < 1_000_000):
        raise ValueError("Payload exceeds permitted range (0-999,999).")

    # Ephemeral randomness (the 'r' parameter)
    nonce = randbelow(ORDER - 1) + 1

    # Standard ECC ElGamal: (g^r, pk^r * g^m)
    # Using additive notation as requested
    part_a = nonce * BASE_PT
    part_b = (nonce * target_pk) + (val * BASE_PT)

    return (part_a, part_b), nonce

def extract_message(priv_key: int, cipher: Tuple[object, object], limit: int = 1_000_000) -> int:
    """
    Decrypts the ciphertext by removing the blinding factor and solving 
    the discrete logarithm via Baby-Step Giant-Step.
    """
    pt_a, pt_b = cipher

    # Recover the point M = g^m = pt_b - priv_key * pt_a
    # sk_inv = -sk mod q
    sk_inv = (-priv_key % ORDER)
    recovered_pt = pt_b + (sk_inv * pt_a)

    # Resolve m = log_g(M)
    result = solve_discrete_log(recovered_pt, limit)

    if result is None:
        raise RuntimeError("Decryption failed: point not found within search space.")

    return result

def solve_discrete_log(target_pt, upper_bound: int) -> Optional[int]:
    """
    Baby-Step Giant-Step (BSGS) implementation to find m such that m*G = target_pt.
    Optimized for memory by using coordinate-based lookups.
    """
    if target_pt == IDENTITY or target_pt is None:
        return 0

    # Determine step size
    step_size = int(math.sqrt(upper_bound)) + 1

    # --- Phase 1: Baby Steps ---
    # Store precomputed values in a hash map
    lookup_table = {}
    walker = IDENTITY
    for i in range(step_size):
        # Keying by coordinates to avoid object identity issues
        coord_key = (walker.x, walker.y) if walker != IDENTITY else (0, 0)
        lookup_table[coord_key] = i
        walker = walker + BASE_PT

    # --- Phase 2: Giant Steps ---
    jump = step_size * BASE_PT
    backwards_jump = (-1 % ORDER) * jump
    
    current_search_pt = target_pt
    for j in range(step_size):
        current_key = (current_search_pt.x, current_search_pt.y) if current_search_pt != IDENTITY else (0, 0)
        
        if current_key in lookup_table:
            # Formula: m = j*step_size + i
            candidate = j * step_size + lookup_table[current_key]
            if candidate < upper_bound:
                return candidate
        
        current_search_pt = current_search_pt + backwards_jump

    return None

def combine_ciphertexts(ctx_1: Tuple[object, object], ctx_2: Tuple[object, object]) -> Tuple[object, object]:
    """
    Leverages homomorphic property: Enc(m1) + Enc(m2) = Enc(m1 + m2).
    """
    u1, v1 = ctx_1
    u2, v2 = ctx_2
    return (u1 + u2, v1 + v2)

def pack_ciphertext(ctx: Tuple[object, object]) -> bytes:
    """Converts a pair of points into a byte sequence."""
    return group_element_to_bytes(ctx[0]) + group_element_to_bytes(ctx[1])

def unpack_ciphertext(raw_bytes: bytes) -> Tuple[object, object]:
    """Reconstructs points from a 128-byte sequence."""
    from group import group_element_from_bytes
    if len(raw_bytes) != 128:
        raise ValueError("Invalid buffer size for ElGamal ciphertext.")
    
    u = group_element_from_bytes(raw_bytes[:64])
    v = group_element_from_bytes(raw_bytes[64:])
    return (u, v)