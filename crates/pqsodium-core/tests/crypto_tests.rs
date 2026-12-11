use pqsodium_core::{
    decrypt, decrypt_with_keyring, encrypt, generate_encryption_keypair, generate_signing_keypair,
    sign, verify, CryptoError, EncryptionPublicKey, EncryptionSecretKey, KeyRing,
    SigningPublicKey, SigningSecretKey,
};

#[test]
fn test_encrypt_decrypt_roundtrip() {
    let kp = generate_encryption_keypair();
    let plaintext = b"quantum-safe secret message";
    let aad = b"context:user-42";

    let ct = encrypt(plaintext, &kp.public, aad).expect("encrypt");
    let pt = decrypt(&ct, &kp.secret, aad).expect("decrypt");
    assert_eq!(pt, plaintext);
}

#[test]
fn test_encrypt_decrypt_empty_plaintext_and_aad() {
    let kp = generate_encryption_keypair();
    let ct = encrypt(b"", &kp.public, b"").expect("encrypt");
    let pt = decrypt(&ct, &kp.secret, b"").expect("decrypt");
    assert!(pt.is_empty());
}

#[test]
fn test_decrypt_rejects_tampered_aad_header_and_ciphertext() {
    let kp = generate_encryption_keypair();
    let ct = encrypt(b"top secret", &kp.public, b"aad-1").expect("encrypt");

    // Wrong AAD
    assert_eq!(
        decrypt(&ct, &kp.secret, b"aad-2"),
        Err(CryptoError::AuthenticationFailed)
    );

    // Tampered key_id in header (authenticated via AAD)
    let mut bad_header = ct.clone();
    bad_header[8] ^= 0xFF;
    assert_eq!(
        decrypt(&bad_header, &kp.secret, b"aad-1"),
        Err(CryptoError::AuthenticationFailed)
    );

    // Unsupported version
    let mut bad_ver = ct.clone();
    bad_ver[4] = 0x99;
    assert_eq!(
        decrypt(&bad_ver, &kp.secret, b"aad-1"),
        Err(CryptoError::UnsupportedVersion(0x99))
    );

    // Tampered ciphertext body
    let mut bad_ct = ct.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x01;
    assert_eq!(
        decrypt(&bad_ct, &kp.secret, b"aad-1"),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn test_decrypt_rejects_wrong_key() {
    let kp1 = generate_encryption_keypair();
    let kp2 = generate_encryption_keypair();
    let ct = encrypt(b"hello", &kp1.public, b"").expect("encrypt");
    assert_eq!(
        decrypt(&ct, &kp2.secret, b""),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn test_keyring_rotation() {
    let kp1 = generate_encryption_keypair();
    let kp2 = generate_encryption_keypair();
    let kp3 = generate_encryption_keypair();

    let ct1 = encrypt(b"msg-v1", &kp1.public, b"ctx").expect("encrypt 1");
    let ct2 = encrypt(b"msg-v2", &kp2.public, b"ctx").expect("encrypt 2");
    let ct3 = encrypt(b"msg-v3", &kp3.public, b"ctx").expect("encrypt 3");

    let mut ring = KeyRing::new();
    ring.add_keypair(&kp1);
    ring.add_keypair(&kp2);

    assert_eq!(decrypt_with_keyring(&ct1, &ring, b"ctx").unwrap(), b"msg-v1");
    assert_eq!(decrypt_with_keyring(&ct2, &ring, b"ctx").unwrap(), b"msg-v2");
    assert_eq!(
        decrypt_with_keyring(&ct3, &ring, b"ctx"),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn test_sign_verify_roundtrip_and_tamper() {
    let kp = generate_signing_keypair();
    let kp_other = generate_signing_keypair();
    let msg = b"authenticate this payload";

    let sig = sign(msg, &kp.secret).expect("sign");
    assert!(verify(msg, &sig, &kp.public).is_ok());

    // Tampered message
    assert_eq!(
        verify(b"authenticate this payloae", &sig, &kp.public),
        Err(CryptoError::AuthenticationFailed)
    );

    // Wrong public key
    assert_eq!(
        verify(msg, &sig, &kp_other.public),
        Err(CryptoError::AuthenticationFailed)
    );

    // Tampered signature byte (in ML-DSA portion near the end)
    let mut bad_sig = sig.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert_eq!(
        verify(msg, &bad_sig, &kp.public),
        Err(CryptoError::AuthenticationFailed)
    );

    // Tampered Ed25519 portion (right after 15-byte header)
    let mut bad_ed = sig.clone();
    bad_ed[16] ^= 0x01;
    assert_eq!(
        verify(msg, &bad_ed, &kp.public),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn test_key_serialization_roundtrip() {
    let enc_kp = generate_encryption_keypair();
    let enc_pk = EncryptionPublicKey::from_bytes(enc_kp.public.as_bytes()).unwrap();
    let enc_sk = EncryptionSecretKey::from_bytes(enc_kp.secret.as_bytes()).unwrap();
    let ct = encrypt(b"roundtrip", &enc_pk, b"").unwrap();
    assert_eq!(decrypt(&ct, &enc_sk, b"").unwrap(), b"roundtrip");

    let sig_kp = generate_signing_keypair();
    let sig_pk = SigningPublicKey::from_bytes(sig_kp.public.as_bytes()).unwrap();
    let sig_sk = SigningSecretKey::from_bytes(sig_kp.secret.as_bytes()).unwrap();
    let sig = sign(b"roundtrip", &sig_sk).unwrap();
    assert!(verify(b"roundtrip", &sig, &sig_pk).is_ok());
}
