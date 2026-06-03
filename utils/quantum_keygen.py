"""
Module: Quantum Key Generator
Responsibility: Simulate BB84 Quantum Key Distribution protocol to generate session keys
Steps Covered: Step 7 (Quantum-Assisted Secure Session Key Generation)

BB84 Protocol Simulation:
  1. Alice generates random bits + random basis (rectilinear/diagonal)
  2. Bob measures with random basis
  3. They compare bases over public channel (sifting)
  4. Matching-basis bits form the raw key (sifted key)
  5. We use the sifted key as entropy to produce a 256-bit AES key
"""

import random
import hashlib
import os


# ─────────────────────────────────────────────
# BB84 Core Simulation
# ─────────────────────────────────────────────

RECTILINEAR = "+"
DIAGONAL    = "x"


def _alice_prepare(n_bits: int):
    """Alice prepares n_bits qubits with random bits and random bases."""
    bits  = [random.randint(0, 1) for _ in range(n_bits)]
    bases = [random.choice([RECTILINEAR, DIAGONAL]) for _ in range(n_bits)]
    return bits, bases


def _bob_measure(alice_bits: list, alice_bases: list):
    """Bob measures each qubit with a randomly chosen basis."""
    bob_bases   = [random.choice([RECTILINEAR, DIAGONAL]) for _ in range(len(alice_bits))]
    bob_results = []
    for i, basis in enumerate(bob_bases):
        if basis == alice_bases[i]:
            # Correct basis → perfect measurement
            bob_results.append(alice_bits[i])
        else:
            # Wrong basis → random result
            bob_results.append(random.randint(0, 1))
    return bob_results, bob_bases


def _sift_key(alice_bits, alice_bases, bob_bases, bob_results):
    """Keep only bits where Alice and Bob used the same basis (sifted key)."""
    sifted = []
    for i in range(len(alice_bits)):
        if alice_bases[i] == bob_bases[i]:
            sifted.append(bob_results[i])
    return sifted


def simulate_bb84(n_qubits: int = 512) -> dict:
    """
    Run the BB84 simulation and return a 256-bit key + protocol statistics.
    """
    alice_bits, alice_bases = _alice_prepare(n_qubits)
    bob_results, bob_bases  = _bob_measure(alice_bits, alice_bases)
    sifted_key              = _sift_key(alice_bits, alice_bases, bob_bases, bob_results)

    # Convert sifted bits to bytes, then hash to 256-bit key
    n_bytes     = len(sifted_key) // 8
    raw_bytes   = bytes(
        int("".join(str(b) for b in sifted_key[i*8:(i+1)*8]), 2)
        for i in range(n_bytes)
    )
    # Add OS randomness for true hybrid security
    seed        = raw_bytes + os.urandom(32)
    key_256bit  = hashlib.sha256(seed).hexdigest()

    matching_bases = sum(1 for a, b in zip(alice_bases, bob_bases) if a == b)

    return {
        "key_hex":          key_256bit,
        "key_bytes":        bytes.fromhex(key_256bit),
        "qubits_sent":      n_qubits,
        "matching_bases":   matching_bases,
        "sifted_key_length": len(sifted_key),
        "efficiency":       round(len(sifted_key) / n_qubits * 100, 1),
    }


# ─────────────────────────────────────────────
# Convenience wrapper
# ─────────────────────────────────────────────

def generate_quantum_key() -> dict:
    """Public API: generate a fresh quantum-assisted 256-bit session key."""
    return simulate_bb84(n_qubits=512)
