"""
Validation suite for the Electronic Voting System.
Fixed to match the finalize_results return signature.
"""

import unittest
from voting import submit_ballot, tally_election, finalize_results
from elgamal import generate_keypair
from schnorr import create_schnorr_keys

class VotingIntegrityTests(unittest.TestCase):

    def setUp(self):
        """Initialize election parameters."""
        # manager_sk, manager_pk
        self.sk_m, self.pk_m = generate_keypair()

    def test_single_vote_flow(self):
        """Tests end-to-end encryption, signing, and decryption for one voter."""
        sk_v, pk_v = create_schnorr_keys()
        ballot = submit_ballot(sk_v, self.pk_m, 'Alice')
        
        # Tally and verify
        total_ct, count = tally_election(self.pk_m, [ballot])
        
        # FIX: Unpack 3 values (results, raw_total, proof)
        results, raw_total, proof = finalize_results(self.sk_m, self.pk_m, total_ct, count)
        
        self.assertEqual(results[0], 1) # Alice should have 1 vote
        self.assertEqual(sum(results), 1)
        self.assertEqual(raw_total, 1) # Raw total for Alice is 1

    def test_homomorphic_tally(self):
        """Checks if multiple votes aggregate correctly (Homomorphism)."""
        # Alice (1) + Bob (10) + Alice (1) + Charlie (100) + Bob (10) = 122
        choices = ['Alice', 'Bob', 'Alice', 'Charlie', 'Bob']
        ballots = []
        for c in choices:
            sk, _ = create_schnorr_keys()
            ballots.append(submit_ballot(sk, self.pk_m, c))
            
        total_ct, count = tally_election(self.pk_m, ballots)
        
        # FIX: Unpack 3 values
        (a, b, c), raw_total, proof = finalize_results(self.sk_m, self.pk_m, total_ct, count)
        
        self.assertEqual(a, 2)
        self.assertEqual(b, 2)
        self.assertEqual(c, 1)
        self.assertEqual(raw_total, 122)

    def test_malformed_vote_rejection(self):
        """Ensures that invalid candidate logic is caught."""
        sk_v, _ = create_schnorr_keys()
        # Should raise ValueError because candidate is not in CANDIDATE_MAP
        with self.assertRaises(Exception):
            submit_ballot(sk_v, self.pk_m, 'MickeyMouse')

if __name__ == "__main__":
    unittest.main()