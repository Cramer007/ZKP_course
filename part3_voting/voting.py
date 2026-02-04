"""
Main Voting Logic and Simulation Module.
Implements ElGamal homomorphic tallying with Schnorr signatures and ZK proofs.
"""

from dataclasses import dataclass
from typing import List, Dict, Tuple, Any
from elgamal import generate_keypair, create_encryption, extract_message, combine_ciphertexts, pack_ciphertext
from schnorr import create_schnorr_keys, generate_signature, validate_signature
from zkproofs import VoteValidityProof, DecryptionProof
from group import BASE_POINT as G

# Constants for candidate encoding
CANDIDATE_MAP = {'Alice': 1, 'Bob': 10, 'Charlie': 100}

@dataclass
class Ballot:
    """Container for a single encrypted and signed vote."""
    payload: Tuple[object, object]
    auth_sig: Tuple[object, int]
    valid_proof: Dict[str, Any]
    voter_key: object

def submit_ballot(voter_sk: int, manager_pk: object, choice: str) -> Ballot:
    """Processes a user's choice into a secure Ballot."""
    if choice not in CANDIDATE_MAP:
        raise ValueError(f"Unknown candidate: {choice}")
    
    val = CANDIDATE_MAP[choice]
    ct, r = create_encryption(manager_pk, val)
    sig = generate_signature(voter_sk, pack_ciphertext(ct))
    proof = VoteValidityProof.create(manager_pk, ct[0], ct[1], val, r)
    
    return Ballot(ct, sig, proof, voter_sk * G)

def audit_ballot(manager_pk: object, b: Ballot) -> bool:
    """Verifies both the signature and the ZK-proof of a ballot."""
    if not validate_signature(b.voter_key, pack_ciphertext(b.payload), b.auth_sig):
        return False
    return VoteValidityProof.check(manager_pk, b.payload[0], b.payload[1], b.valid_proof)

def tally_election(manager_pk: object, ballots: List[Ballot]) -> Tuple[Tuple[object, object], int]:
    """Aggregates all verified ballots homomorphically."""
    active_ballots = [b for b in ballots if audit_ballot(manager_pk, b)]
    if not active_ballots:
        raise RuntimeError("No valid ballots found for tallying.")
    
    total_ct = active_ballots[0].payload
    for b in active_ballots[1:]:
        total_ct = combine_ciphertexts(total_ct, b.payload)
    
    return total_ct, len(active_ballots)

def finalize_results(manager_sk: int, manager_pk: object, total_ct: Tuple[object, object], count: int):
    """Decrypts the tally and generates a proof of correct decryption."""
    m_raw = extract_message(manager_sk, total_ct, limit=count*100 + 1)
    
    charlie_votes = m_raw // 100
    remainder = m_raw % 100
    bob_votes = remainder // 10
    alice_votes = remainder % 10
    
    if (alice_votes + bob_votes + charlie_votes) != count:
        raise ValueError("Critical error: vote count mismatch during decoding.")
        
    proof = DecryptionProof.create(manager_pk, total_ct[0], total_ct[1], m_raw, manager_sk)
    return (alice_votes, bob_votes, charlie_votes), m_raw, proof

def run_simulation():
    """Simulates the full election process."""
    print("=== Final Project: Electronic Voting Simulation ===\n")
    sk_m, pk_m = generate_keypair()
    
    choices = ['Alice', 'Bob', 'Alice', 'Charlie', 'Alice', 'Charlie']
    ballots = []
    print(f"[*] Casting {len(choices)} votes: {choices}")
    
    for choice in choices:
        sk_v, _ = create_schnorr_keys()
        ballots.append(submit_ballot(sk_v, pk_m, choice))
    
    print("[*] Tallying and verifying ballots...")
    aggregated_ct, valid_count = tally_election(pk_m, ballots)
    results, raw_total, pi_dec = finalize_results(sk_m, pk_m, aggregated_ct, valid_count)
    
    print("\n--- OFFICIAL ELECTION RESULTS ---")
    print(f"Alice   : {results[0]} votes")
    print(f"Bob     : {results[1]} votes")
    print(f"Charlie : {results[2]} votes")
    
    is_valid = DecryptionProof.check(pk_m, aggregated_ct[0], aggregated_ct[1], raw_total, pi_dec)
    print(f"\n[*] Verification of Decryption Proof: {'SUCCESS' if is_valid else 'FAILED'}")

if __name__ == "__main__":
    run_simulation()