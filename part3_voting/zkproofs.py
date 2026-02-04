"""
Non-Interactive Zero-Knowledge Proofs for Voting Integrity.
"""

from hashlib import sha3_256
from secrets import randbelow
from typing import Dict, Any, List
from group import (
    BASE_POINT as G, CURVE_ORDER as Q, 
    point_to_bytes, int_to_buffer, bytes_to_point
)

def generate_multi_hash(*elements) -> int:
    """Unified Fiat-Shamir hash for ZK challenges."""
    context = sha3_256()
    for item in elements:
        if isinstance(item, bytes):
            context.update(item)
        elif hasattr(item, 'x'): # Curve point
            context.update(point_to_bytes(item))
        else:
            context.update(int_to_buffer(int(item)))
    return int.from_bytes(context.digest(), 'big') % Q

class VoteValidityProof:
    """Sigma-protocol (OR-proof) for vote selection in {1, 10, 100}."""
    
    OPTIONS = [1, 10, 100]

    @classmethod
    def create(cls, pk, c1, c2, actual_m: int, rand_r: int) -> Dict[str, Any]:
        idx_real = cls.OPTIONS.index(actual_m)
        g_pts = [v * G for v in cls.OPTIONS]
        
        # State arrays
        r1_list, r2_list = [None]*3, [None]*3
        challenges, responses = [0]*3, [0]*3

        # Simulate non-chosen branches
        for i in range(3):
            if i == idx_real: continue
            
            challenges[i] = randbelow(Q)
            responses[i] = randbelow(Q)
            
            target_pt = c2 + ((-1 % Q) * g_pts[i])
            r1_list[i] = (responses[i] * G) + ((-challenges[i] % Q) * c1)
            r2_list[i] = (responses[i] * pk) + ((-challenges[i] % Q) * target_pt)

        # Handle honest branch
        nonce_k = randbelow(Q - 1) + 1
        r1_list[idx_real] = nonce_k * G
        r2_list[idx_real] = nonce_k * pk

        # Master challenge
        flat_r = []
        for i in range(3): flat_r.extend([r1_list[i], r2_list[i]])
        master_e = generate_multi_hash(pk, c1, c2, *flat_r)

        # Closing the loop
        fake_sum = sum(challenges[i] for i in range(3) if i != idx_real)
        challenges[idx_real] = (master_e - fake_sum) % Q
        responses[idx_real] = (nonce_k + challenges[idx_real] * rand_r) % Q

        return {
            'r1': [point_to_bytes(p).hex() for p in r1_list],
            'r2': [point_to_bytes(p).hex() for p in r2_list],
            'c': challenges,
            's': responses
        }

    @classmethod
    def check(cls, pk, c1, c2, p_dict: Dict) -> bool:
        g_pts = [v * G for v in cls.OPTIONS]
        r1_list = [bytes_to_point(bytes.fromhex(h)) for h in p_dict['r1']]
        r2_list = [bytes_to_point(bytes.fromhex(h)) for h in p_dict['r2']]
        
        flat_r = []
        for i in range(3): flat_r.extend([r1_list[i], r2_list[i]])
        master_e = generate_multi_hash(pk, c1, c2, *flat_r)

        if sum(p_dict['c']) % Q != master_e: return False

        for i in range(3):
            target = c2 + ((-1 % Q) * g_pts[i])
            if not (p_dict['s'][i] * G == r1_list[i] + (p_dict['c'][i] * c1)): return False
            if not (p_dict['s'][i] * pk == r2_list[i] + (p_dict['c'][i] * target)): return False
        return True

class DecryptionProof:
    """Chaum-Pedersen proof for correct ElGamal decryption."""
    
    @staticmethod
    def create(pk, c1, c2, m_val: int, sk: int) -> Dict:
        target = c2 + ((-1 % Q) * (m_val * G))
        blind = randbelow(Q - 1) + 1
        
        a1, a2 = blind * G, blind * c1
        e = generate_multi_hash(pk, c1, c2, m_val, a1, a2)
        s = (blind + e * sk) % Q
        
        return {'a1': point_to_bytes(a1).hex(), 'a2': point_to_bytes(a2).hex(), 'e': e, 's': s}

    @staticmethod
    def check(pk, c1, c2, m_val: int, p_dict: Dict) -> bool:
        a1, a2 = bytes_to_point(bytes.fromhex(p_dict['a1'])), bytes_to_point(bytes.fromhex(p_dict['a2']))
        if p_dict['e'] != generate_multi_hash(pk, c1, c2, m_val, a1, a2): return False
        
        target = c2 + ((-1 % Q) * (m_val * G))
        if not (p_dict['s'] * G == a1 + (p_dict['e'] * pk)): return False
        if not (p_dict['s'] * c1 == a2 + (p_dict['e'] * target)): return False
        return True