"""
Tests for the 3-coloring ZKP protocol.

This module tests the commitment scheme, Merkle tree, and coloring validation.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'part2_3col'))

import unittest
import networkx as nx
from utils import commit, verify_commitment, is_valid_coloring, MerkleTree
from gen_3col import gen_3col


class TestCommitmentScheme(unittest.TestCase):
    """Tests for the commitment scheme."""

    def test_commitment_verification(self):
        """Test that valid commitments verify correctly."""
        message = b'test message'
        c, r = commit(message)

        self.assertTrue(verify_commitment(c, message, r))

    def test_commitment_binding(self):
        """Test that commitments are binding (different messages don't verify)."""
        message1 = b'message 1'
        message2 = b'message 2'
        c, r = commit(message1)

        self.assertFalse(verify_commitment(c, message2, r))

    def test_commitment_hiding(self):
        """Test that same message produces different commitments."""
        message = b'same message'
        c1, r1 = commit(message)
        c2, r2 = commit(message)

        # Different randomness should give different commitments
        self.assertNotEqual(c1, c2)
        # But both should verify
        self.assertTrue(verify_commitment(c1, message, r1))
        self.assertTrue(verify_commitment(c2, message, r2))

    def test_commitment_length(self):
        """Test commitment and randomness lengths."""
        c, r = commit(b'test')
        self.assertEqual(len(c), 32)  # SHA3-256 output
        self.assertEqual(len(r), 32)


class TestMerkleTree(unittest.TestCase):
    """Tests for the Merkle tree implementation."""

    def test_merkle_tree_small(self):
        """Test Merkle tree with small number of leaves."""
        leaves = [commit(i.to_bytes(1, 'big'))[0] for i in range(4)]
        tree = MerkleTree(leaves)

        # Verify all proofs
        for i in range(4):
            proof = tree.get_proof(i)
            self.assertTrue(MerkleTree.verify_proof(tree.root, leaves[i], i, proof))

    def test_merkle_tree_large(self):
        """Test Merkle tree with larger number of leaves."""
        leaves = [commit(i.to_bytes(2, 'big'))[0] for i in range(100)]
        tree = MerkleTree(leaves)

        # Verify random proofs
        for i in [0, 25, 50, 75, 99]:
            proof = tree.get_proof(i)
            self.assertTrue(MerkleTree.verify_proof(tree.root, leaves[i], i, proof))

    def test_merkle_tree_invalid_proof(self):
        """Test that invalid proofs are rejected."""
        leaves = [commit(i.to_bytes(1, 'big'))[0] for i in range(8)]
        tree = MerkleTree(leaves)

        # Get proof for index 0
        proof = tree.get_proof(0)

        # Should fail with wrong leaf
        wrong_leaf = commit(b'wrong')[0]
        self.assertFalse(MerkleTree.verify_proof(tree.root, wrong_leaf, 0, proof))

        # Should fail with proof for different index
        proof_for_4 = tree.get_proof(4)
        self.assertFalse(MerkleTree.verify_proof(tree.root, leaves[0], 0, proof_for_4))


class TestColoringValidation(unittest.TestCase):
    """Tests for coloring validation."""

    def test_valid_coloring(self):
        """Test that valid colorings are accepted."""
        G = nx.Graph()
        G.add_edges_from([(0, 1), (1, 2), (2, 0)])
        coloring = [0, 1, 2]  # Valid 3-coloring of triangle

        self.assertTrue(is_valid_coloring(G, coloring))

    def test_invalid_coloring_same_color(self):
        """Test that colorings with adjacent same colors are rejected."""
        G = nx.Graph()
        G.add_edges_from([(0, 1), (1, 2)])
        coloring = [0, 0, 1]  # Vertices 0 and 1 have same color but are adjacent

        self.assertFalse(is_valid_coloring(G, coloring))

    def test_invalid_coloring_wrong_length(self):
        """Test that colorings with wrong length are rejected."""
        G = nx.Graph()
        G.add_nodes_from([0, 1, 2])
        coloring = [0, 1]  # Too short

        self.assertFalse(is_valid_coloring(G, coloring))

    def test_invalid_coloring_invalid_color(self):
        """Test that colorings with invalid colors are rejected."""
        G = nx.Graph()
        G.add_nodes_from([0, 1, 2])
        coloring = [0, 1, 3]  # Color 3 is invalid

        self.assertFalse(is_valid_coloring(G, coloring))


class TestGraphGeneration(unittest.TestCase):
    """Tests for 3-colorable graph generation."""

    def test_gen_3col_produces_valid_coloring(self):
        """Test that generated graphs have valid colorings."""
        G, coloring = gen_3col(30)

        self.assertTrue(is_valid_coloring(G, coloring))

    def test_gen_3col_different_sizes(self):
        """Test generation with different sizes."""
        for n in [12, 30, 99]:
            G, coloring = gen_3col(n)
            self.assertEqual(G.number_of_nodes(), n)
            self.assertEqual(len(coloring), n)
            self.assertTrue(is_valid_coloring(G, coloring))


class TestSoundnessAnalysis(unittest.TestCase):
    """Tests related to soundness analysis."""

    def test_soundness_error_formula(self):
        """Test the soundness error calculation for k=1."""
        # For a graph with m edges, soundness error with k=1 is (m-1)/m

        # Example: m = 10 edges
        m = 10
        soundness_error_k1 = (m - 1) / m
        self.assertAlmostEqual(soundness_error_k1, 0.9)

        # For soundness error <= 2^(-40), need k such that ((m-1)/m)^k <= 2^(-40)
        # k >= 40 * ln(2) / ln(m/(m-1))

        import math
        target_error = 2 ** (-40)

        # For m = 10
        k_needed = math.ceil(40 * math.log(2) / math.log(m / (m - 1)))
        actual_error = ((m - 1) / m) ** k_needed
        self.assertLessEqual(actual_error, target_error)


if __name__ == '__main__':
    unittest.main()
