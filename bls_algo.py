
"""
Post-Quantum Cryptography migration example.

Algorithms:
- ML-DSA-65: Digital signatures (FIPS 204)
- ML-KEM-768: Key encapsulation (FIPS 203)

Install:
    pip install pqcrypto
"""

from dataclasses import dataclass

from pqcrypto.sign.ml_dsa_65 import (
    generate_keypair as generate_mldsa_keypair,
    sign as mldsa_sign,
    verify as mldsa_verify,
)

from pqcrypto.kem.ml_kem_768 import (
    generate_keypair as generate_mlkem_keypair,
    encrypt as mlkem_encapsulate,
    decrypt as mlkem_decapsulate,
)


# --------------------------------------------------
# ML-DSA: Digital signatures
# --------------------------------------------------

@dataclass
class SigningKeys:
    public_key: bytes
    secret_key: bytes


def generate_signing_keys() -> SigningKeys:
    public_key, secret_key = generate_mldsa_keypair()

    return SigningKeys(
        public_key=public_key,
        secret_key=secret_key,
    )


def sign_attestation(secret_key: bytes, message: bytes) -> bytes:
    """Create an ML-DSA-65 digital signature."""
    return mldsa_sign(secret_key, message)


def verify_attestation(
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify an ML-DSA-65 signature."""
    try:
        return mldsa_verify(public_key, message, signature)
    except (ValueError, TypeError):
        return False


# Compatibility-oriented signature functions.
# These now use ML-DSA instead of their original ECC schemes.

def sign_block(secret_key: bytes, message: bytes) -> bytes:
    return mldsa_sign(secret_key, message)


def sign_taproot(
    secret_key: bytes,
    message: bytes,
) -> bytes:
    """PQC replacement for a classical Schnorr signing workflow."""
    return mldsa_sign(secret_key, message)


def sign_identity(
    secret_key: bytes,
    message: bytes,
) -> bytes:
    """PQC signature replacement for the SM9 signing workflow."""
    return mldsa_sign(secret_key, message)


def sign_gost(
    secret_key: bytes,
    digest: bytes,
) -> bytes:
    """PQC signature replacement for the GOST signing workflow."""
    return mldsa_sign(secret_key, digest)


# --------------------------------------------------
# ML-KEM: Key encapsulation
# --------------------------------------------------

@dataclass
class EncryptionKeys:
    public_key: bytes
    secret_key: bytes


def generate_encryption_keys() -> EncryptionKeys:
    public_key, secret_key = generate_mlkem_keypair()

    return EncryptionKeys(
        public_key=public_key,
        secret_key=secret_key,
    )


def establish_wallet_shared_secret(
    receiver_public_key: bytes,
) -> tuple[bytes, bytes]:
    """
    Encapsulate a shared secret using ML-KEM-768.

    Returns:
        ciphertext, shared_secret
    """
    ciphertext, shared_secret = mlkem_encapsulate(
        receiver_public_key
    )

    return ciphertext, shared_secret


def recover_wallet_shared_secret(
    receiver_secret_key: bytes,
    ciphertext: bytes,
) -> bytes:
    """Recover the shared secret using ML-KEM-768."""
    return mlkem_decapsulate(
        receiver_secret_key,
        ciphertext,
    )


# --------------------------------------------------
# Legacy algorithms requiring separate migration
# --------------------------------------------------

def homomorphic_keys():
    """
    Paillier is retained temporarily.

    This operation needs a separate review of the
    homomorphic-encryption requirements and threat model.
    """
    raise NotImplementedError(
        "Paillier migration requires a separately selected "
        "homomorphic encryption scheme."
    )


def rabin_seal(message_int: int, public_n: int) -> int:
    """
    Legacy Rabin encryption is intentionally disabled
    pending a separately designed migration.
    """
    raise NotImplementedError(
        "Rabin encryption requires a separately reviewed "
        "encryption and key-management design."
    )
