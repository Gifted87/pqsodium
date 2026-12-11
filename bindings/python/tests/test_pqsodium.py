import pytest
import pqsodium


def test_encrypt_decrypt_roundtrip():
    pk, sk = pqsodium.generate_encryption_keypair()
    ct = pqsodium.encrypt(b"hello post-quantum world", pk, b"ctx")
    pt = pqsodium.decrypt(ct, sk, b"ctx")
    assert pt == b"hello post-quantum world"


def test_decrypt_tamper_fails():
    pk, sk = pqsodium.generate_encryption_keypair()
    ct = pqsodium.encrypt(b"secret", pk, b"aad-1")
    with pytest.raises(ValueError):
        pqsodium.decrypt(ct, sk, b"aad-2")


def test_keyring_rotation():
    pk1, sk1 = pqsodium.generate_encryption_keypair()
    pk2, sk2 = pqsodium.generate_encryption_keypair()

    ct1 = pqsodium.encrypt(b"v1", pk1)
    ct2 = pqsodium.encrypt(b"v2", pk2)

    ring = pqsodium.KeyRing()
    ring.add_key(sk1, pk1)
    ring.add_key(sk2, pk2)

    assert pqsodium.decrypt(ct1, ring) == b"v1"
    assert pqsodium.decrypt(ct2, ring) == b"v2"


def test_sign_verify():
    pk, sk = pqsodium.generate_signing_keypair()
    sig = pqsodium.sign(b"important payload", sk)
    assert pqsodium.verify(b"important payload", sig, pk) is True
    assert pqsodium.verify(b"tampered payload", sig, pk) is False
