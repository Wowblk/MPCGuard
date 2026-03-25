"""
Threshold CKKS Decryption - Real World Protocol (OpenFHE simulation)
====================================================================
Simulates 3-party Threshold CKKS as implemented in OpenFHE.

Party structure:
  - Party 0: corrupted (adversary) — decryptor
  - Party 1: honest decryptor
  - Party 2: honest decryptor

Protocol:
  1. Key generation: each party i holds secret key share s_i.
     Collective secret key s = s_0 + s_1 + s_2.
  2. Encryption: ct = Enc(secret) under collective public key.
  3. Threshold decryption:
       Party i computes partial share:  p_i = s_i * ct[1] + e_i'
       Party 0 additionally adds ct[0]: p_0 = s_0 * ct[1] + ct[0] + e_0'
       Final result: m* = sum(p_i) ≈ plaintext

Adversary (party 0) view recorded per trial:
  - ct[0], ct[1]          (ciphertext — public)
  - p_1, p_2              (partial decryption shares from honest parties)

Leakage bug (Li-Micciancio, EUROCRYPT 2021):
  - SECURE:   smudging noise e_i' ~ N(0, Q/SMUDGE_FACTOR) dominates the share
  - BUGGY:    smudging noise e_i' ~ N(0, SIGMA=3.2) is too small;
              adversary can solve p_j ≈ s_j * ct[1] for s_j over multiple trials
              (LWE attack), then decrypt future ciphertexts.

Usage:
  python test_threshold_ckks.py --secret 42 --try_times 500 \\
      --real_view_data_dir ./real_view_data/threshold_ckks/ \\
      --bug_file ./found_bugs/threshold_ckks \\
      [--buggy]

MPCGuard detects the bug by training a classifier to distinguish views
recorded for secret1 vs secret2, comparing real-world accuracy to the
ideal-world baseline.
"""

import numpy as np
import argparse
import os
import sys
from tqdm import tqdm

# ============================================================
# CKKS Parameters
# Kept small (N=64) so the test runs fast; real OpenFHE uses N=2^12..2^16
# ============================================================
N = 64           # Polynomial degree
LOG_Q = 30       # Log of ciphertext modulus
Q = 1 << LOG_Q   # Ciphertext modulus (2^30)
SIGMA = 3.2      # Standard CKKS Gaussian noise (encryption noise)

# Smudging noise for SECURE threshold decryption (OpenFHE default)
# Must be >> ||s_i * ct[1]|| to statistically hide s_i
SECURE_SMUDGE_SIGMA = Q / 4.0

# Smudging noise for BUGGY threshold decryption
# Same as CKKS encryption noise — far too small to mask the key share
BUGGY_SMUDGE_SIGMA = SIGMA

N_PARTIES = 3
CORRUPTED_PARTY = 0


# ============================================================
# Polynomial arithmetic in Z_Q[x] / (x^N + 1)  (negacyclic)
# ============================================================

def _poly_mul(a, b):
    """
    Negacyclic polynomial multiplication mod (x^N + 1) and mod Q.
    Result[k] = sum_{i+j=k mod N} ± a[i]*b[j]  (sign = -1 if i+j >= N).
    """
    a = a.astype(object)
    b = b.astype(object)
    result = np.zeros(N, dtype=object)
    for i in range(N):
        for j in range(N):
            idx = (i + j) % N
            sign = -1 if (i + j) >= N else 1
            result[idx] += sign * a[i] * b[j]
    return (result % Q).astype(np.int64)


def _poly_add(a, b):
    return ((a.astype(object) + b.astype(object)) % Q).astype(np.int64)


def _sample_gaussian(sigma):
    return np.round(np.random.normal(0, sigma, N)).astype(np.int64) % Q


def _sample_uniform():
    return np.random.randint(0, Q, N, dtype=np.int64)


def _sample_ternary():
    """Small {-1, 0, 1} polynomial used for secret keys."""
    return np.random.choice([-1, 0, 1], size=N).astype(np.int64)


# ============================================================
# Key Generation
# ============================================================

def keygen():
    """
    Generate Threshold CKKS key material.

    Returns:
        secret_keys : list of N_PARTIES ternary polynomials s_i
        public_key  : (pk_b, pk_a) such that pk_b ≈ -pk_a * (sum s_i)
    """
    secret_keys = [_sample_ternary() for _ in range(N_PARTIES)]

    # Collective secret key s = s_0 + s_1 + s_2  (mod Q)
    s_collective = np.zeros(N, dtype=np.int64)
    for sk in secret_keys:
        s_collective = _poly_add(s_collective, sk)

    # Public key:  pk_b = -pk_a * s + e
    pk_a = _sample_uniform()
    e = _sample_gaussian(SIGMA)
    pk_b = _poly_add((-_poly_mul(pk_a, s_collective)) % Q, e)

    return secret_keys, (pk_b, pk_a)


# ============================================================
# Encryption
# ============================================================

def encrypt(m_poly, public_key):
    """
    CKKS encryption:
      ct[0] = pk_b * r + m + e0
      ct[1] = pk_a * r + e1
    where r is fresh ternary randomness.
    """
    pk_b, pk_a = public_key
    r = _sample_ternary()
    e0 = _sample_gaussian(SIGMA)
    e1 = _sample_gaussian(SIGMA)

    ct0 = _poly_add(_poly_add(_poly_mul(pk_b, r), m_poly), e0)
    ct1 = _poly_add(_poly_mul(pk_a, r), e1)
    return (ct0, ct1)


def encode_secret(secret):
    """
    Encode a 64-bit integer as a constant-term CKKS polynomial.
    Only the constant coefficient is non-zero; higher terms are 0.
    """
    m = np.zeros(N, dtype=np.int64)
    m[0] = int(secret) % Q
    return m


# ============================================================
# Threshold Decryption
# ============================================================

def partial_decrypt(party_idx, sk_i, ct, smudge_sigma):
    """
    Compute partial decryption share for party party_idx.

    Secure protocol (OpenFHE):
        p_i = s_i * ct[1] + e_i'      (e_i' ~ N(0, smudge_sigma))
    Party 0 adds ct[0]:
        p_0 = s_0 * ct[1] + ct[0] + e_0'

    Security requirement:
        smudge_sigma >> ||s_i * ct[1]||_inf
        so that e_i' statistically hides s_i (smudging / noise flooding).

    Bug:
        If smudge_sigma == SIGMA (standard CKKS noise), the adversary
        who collects many pairs (ct[1], p_j) can solve for s_j because
        p_j ≈ s_j * ct[1]  forms an LWE instance with small noise.
    """
    ct0, ct1 = ct
    e_i = _sample_gaussian(smudge_sigma)

    p_i = _poly_add(_poly_mul(sk_i, ct1), e_i)

    if party_idx == 0:
        p_i = _poly_add(p_i, ct0)

    return p_i


def combine_shares(partial_shares):
    """
    m* = sum_i(p_i)  (centered mod Q)
    Returns the combined polynomial; m*[0] approximates the plaintext.
    """
    result = np.zeros(N, dtype=np.int64)
    for p in partial_shares:
        result = _poly_add(result, p)
    # Center around 0
    result = np.where(result > Q // 2, result - Q, result)
    return result


# ============================================================
# Main protocol runner
# ============================================================

def run(secret, try_times, smudge_sigma, real_view_data_dir, no_record=False,
        vul_index=-1, bug_file_path=None):
    """
    Run the threshold decryption protocol try_times times with the same
    key material (realistic deployment) but fresh encryption randomness.

    Adversary (party 0) sees per trial:
        ct[0]  — N coefficients
        ct[1]  — N coefficients
        p_1    — N coefficients  (honest party 1 partial share)
        p_2    — N coefficients  (honest party 2 partial share)
    Total view length: 4 * N = 256 integers per trial.

    Buggy vs secure determined by smudge_sigma:
        BUGGY_SMUDGE_SIGMA  → p_j ≈ s_j * ct[1],  adversary can recover s_j
        SECURE_SMUDGE_SIGMA → p_j is dominated by noise, s_j stays hidden
    """
    import my_print_tool
    my_print_tool.folder_path = real_view_data_dir
    my_print_tool.bug_file = bug_file_path
    if no_record:
        my_print_tool.vulnerability_message_idx = vul_index
        my_print_tool.is_record = False
    my_print_tool.init(secret, real_view_data_dir)

    # Keys are generated ONCE and reused across all trials
    # (This is the realistic deployment model; key reuse is required for the
    #  Li-Micciancio attack to accumulate enough LWE equations.)
    secret_keys, public_key = keygen()

    for trial in tqdm(range(try_times), desc=f"secret={secret}"):
        # Fresh encryption randomness each trial
        m_poly = encode_secret(secret)
        ct = encrypt(m_poly, public_key)

        # Each party computes their partial share
        partial_shares = [
            partial_decrypt(i, secret_keys[i], ct, smudge_sigma)
            for i in range(N_PARTIES)
        ]

        # --------------------------------------------------------
        # Record adversary (party 0) view:
        #   ct[0], ct[1]   — public ciphertext components
        #   p_1, p_2       — partial shares from honest parties
        #
        # The test: can a classifier distinguish views for two different
        # secrets? If so (real accuracy >> ideal accuracy), leakage exists.
        # --------------------------------------------------------

        # Ciphertext components (public — part of adversary view)
        my_print_tool.record_values(ct[0].tolist(), party=CORRUPTED_PARTY)
        my_print_tool.record_values(ct[1].tolist(), party=CORRUPTED_PARTY)

        # Partial shares from HONEST parties only
        for j in range(1, N_PARTIES):
            my_print_tool.record_values(
                partial_shares[j].tolist(), party=CORRUPTED_PARTY
            )

        # Decrypted output (constant term of recovered plaintext)
        m_recovered = combine_shares(partial_shares)
        output_val = int(m_recovered[0])

        # Write output for the victim party (party 1)
        # Used by detect_leakage_for_output: can adversary predict parity of
        # party 1's partial share from their own view?
        my_print_tool.record_output(
            int(partial_shares[1][0]), party=1
        )

        # Write dummy view files for parties 1 and 2
        # (required by exist_real_review_data_of_secret which checks all parties)
        my_print_tool.record_values([0], party=1)
        my_print_tool.record_values([0], party=2)
        my_print_tool.record_output(output_val, party=2)

        my_print_tool.new_record()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Threshold CKKS leakage test (OpenFHE simulation)"
    )
    parser.add_argument("--secret", type=int, default=42,
                        help="plaintext secret to encrypt")
    parser.add_argument("--try_times", type=int, default=500,
                        help="number of protocol executions")
    parser.add_argument("--bug_file", type=str, default=None)
    parser.add_argument("--real_view_data_dir", type=str,
                        default="./real_view_data/threshold_ckks/")
    parser.add_argument("--no-record", dest="no_record", action="store_true")
    parser.add_argument("--vul_index", type=int, default=-1)
    parser.add_argument("--buggy", action="store_true",
                        help="Use small smudging noise (buggy mode, leaks s_j)")
    args = parser.parse_args()

    smudge_sigma = BUGGY_SMUDGE_SIGMA if args.buggy else SECURE_SMUDGE_SIGMA

    print(f"[threshold_ckks] mode={'BUGGY' if args.buggy else 'SECURE'}, "
          f"smudge_sigma={smudge_sigma:.2f}, N={N}, Q=2^{LOG_Q}")

    run(
        secret=args.secret,
        try_times=args.try_times,
        smudge_sigma=smudge_sigma,
        real_view_data_dir=args.real_view_data_dir,
        no_record=args.no_record,
        vul_index=args.vul_index,
        bug_file_path=args.bug_file,
    )
