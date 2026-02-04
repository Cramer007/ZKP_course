"""
Core Group Operations for secp256k1 Cryptography.
"""

from lightecc import LightECC
from lightecc.interfaces.elliptic_curve import EllipticCurvePoint

# Setup curve parameters
engine = LightECC(form_name='weierstrass', curve_name='secp256k1')

BASE_POINT = engine.G
INF_POINT = engine.O
CURVE_ORDER = engine.n

# Byte-length constraints
POINT_SIZE = 64
SCALAR_SIZE = 32

def int_to_buffer(val: int) -> bytes:
    """Encodes a 256-bit scalar into a byte buffer."""
    if not (0 <= val < 2**256):
        raise ValueError("Scalar out of 256-bit bounds.")
    return val.to_bytes(SCALAR_SIZE, 'little')

def buffer_to_int(buf: bytes) -> int:
    """Decodes a scalar from its byte representation."""
    return int.from_bytes(buf, 'little')

def point_to_bytes(pt) -> bytes:
    """Serializes a curve point (x, y). Infinity is all-zeros."""
    if pt == INF_POINT or pt is None:
        return b'\x00' * POINT_SIZE
    return int_to_buffer(pt.x) + int_to_buffer(pt.y)

def bytes_to_point(buf: bytes):
    """Reconstructs a point from a 64-byte sequence."""
    if len(buf) != POINT_SIZE:
        raise ValueError("Invalid buffer length for curve point.")
    if buf == b'\x00' * POINT_SIZE:
        return INF_POINT
    
    coord_x = buffer_to_int(buf[:SCALAR_SIZE])
    coord_y = buffer_to_int(buf[SCALAR_SIZE:])
    return EllipticCurvePoint(coord_x, coord_y, engine.curve)

def get_mod_inv(val: int, modulus: int) -> int:
    """Calculates modular multiplicative inverse."""
    d, x, _ = run_extended_gcd(val % modulus, modulus)
    if d != 1:
        raise ZeroDivisionError("No modular inverse exists.")
    return x % modulus

def run_extended_gcd(a: int, b: int):
    """Iterative Extended Euclidean Algorithm."""
    prev_x, x = 1, 0
    prev_y, y = 0, 1
    while b:
        q = a // b
        a, b = b, a % b
        prev_x, x = x, prev_x - q * x
        prev_y, y = y, prev_y - q * y
    return a, prev_x, prev_y