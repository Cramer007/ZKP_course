"""
Schnorr Signature Implementation for User Authentication.
"""

from hashlib import sha3_256
from secrets import randbelow
from typing import Tuple
from group import BASE_POINT as G, CURVE_ORDER as Q, point_to_bytes, int_to_buffer, buffer_to_int

def create_schnorr_keys() -> Tuple[int, object]:
    """Returns (secret_key, public_key)."""
    s_key = randbelow(Q - 1) + 1
    p_key = s_key * G
    return s_key, p_key

def compute_fiat_shamir(comm, pk, msg: bytes) -> int:
    """Generates the challenge scalar from commitment and identity."""
    hasher = sha3_256()
    hasher.update(point_to_bytes(comm))
    hasher.update(point_to_bytes(pk))
    hasher.update(msg)
    return int.from_bytes(hasher.digest(), 'big') % Q

def generate_signature(sk: int, payload: bytes) -> Tuple[object, int]:
    """Produces a digital signature (R, s)."""
    pub = sk * G
    ephemeral_k = randbelow(Q - 1) + 1
    commitment = ephemeral_k * G
    
    challenge = compute_fiat_shamir(commitment, pub, payload)
    response = (ephemeral_k + challenge * sk) % Q
    
    return commitment, response

def validate_signature(pub, payload: bytes, sig: Tuple[object, int]) -> bool:
    """Verifies the validity of a signature triple (pub, msg, sig)."""
    comm, resp = sig
    challenge = compute_fiat_shamir(comm, pub, payload)
    
    # Verification: sG = R + c*PK
    return resp * G == comm + (challenge * pub)

def pack_sig(sig: Tuple[object, int]) -> bytes:
    """Serializes signature to 96 bytes."""
    return point_to_bytes(sig[0]) + int_to_buffer(sig[1])

def unpack_sig(data: bytes) -> Tuple[object, int]:
    """Restores signature from bytes."""
    return bytes_to_point(data[:64]), buffer_to_int(data[64:])