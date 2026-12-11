use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey as Ed25519SigningKey, Verifier, VerifyingKey as Ed25519VerifyingKey};
use hkdf::Hkdf;
use ml_dsa::{
    KeyGen, MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use rand::rngs::OsRng;
use rand_core::RngCore;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::envelope::{EnvelopeHeader, FLAG_ENCRYPTED, FLAG_SIGNED, HEADER_LEN, SUITE_V1, VERSION_V1};
use crate::error::{CryptoError, Result};
use crate::keys::{
    EncryptionKeyPair, EncryptionPublicKey, EncryptionSecretKey, SigningKeyPair, SigningPublicKey,
    SigningSecretKey,
};

const X25519_PK_LEN: usize = 32;
const MLKEM768_CT_LEN: usize = 1088;
const NONCE_LEN: usize = 12;
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_SIG_LEN: usize = 3309;

const KEM_DOMAIN_INFO: &[u8] = b"pqsodium-v1-hybrid-kem-aes256gcm";
const SIG_DOMAIN_PREFIX: &[u8] = b"pqsodium-v1-hybrid-sig:";

pub fn generate_encryption_keypair() -> EncryptionKeyPair {
    let mut rng = OsRng;
    let x_sk = X25519StaticSecret::random_from_rng(&mut rng);
    let x_pk = X25519PublicKey::from(&x_sk);

    let (ml_dk, ml_ek) = MlKem768::generate(&mut rng);

    let mut pk_bytes = Vec::with_capacity(X25519_PK_LEN + ml_ek.as_bytes().len());
    pk_bytes.extend_from_slice(x_pk.as_bytes());
    pk_bytes.extend_from_slice(ml_ek.as_bytes().as_slice());

    let mut sk_bytes = Zeroizing::new(Vec::with_capacity(32 + ml_dk.as_bytes().len()));
    sk_bytes.extend_from_slice(&x_sk.to_bytes());
    sk_bytes.extend_from_slice(ml_dk.as_bytes().as_slice());

    let public = EncryptionPublicKey::from_bytes(&pk_bytes).expect("valid generated pk");
    let key_id = public.key_id();
    let secret = EncryptionSecretKey::from_bytes(&sk_bytes)
        .expect("valid generated sk")
        .with_key_id(key_id);

    EncryptionKeyPair { public, secret }
}

pub fn generate_signing_keypair() -> SigningKeyPair {
    let mut rng = OsRng;
    let ed_sk = Ed25519SigningKey::generate(&mut rng);
    let ed_pk = ed_sk.verifying_key();

    let ml_kp = MlDsa65::key_gen(&mut rng);
    let ml_vk_bytes = ml_kp.verifying_key().encode();
    let ml_sk_bytes = ml_kp.signing_key().encode();

    let mut pk_bytes = Vec::with_capacity(32 + ml_vk_bytes.len());
    pk_bytes.extend_from_slice(ed_pk.as_bytes());
    pk_bytes.extend_from_slice(&ml_vk_bytes);

    let mut sk_bytes = Zeroizing::new(Vec::with_capacity(32 + ml_sk_bytes.len()));
    sk_bytes.extend_from_slice(&ed_sk.to_bytes());
    sk_bytes.extend_from_slice(&ml_sk_bytes);

    let public = SigningPublicKey::from_bytes(&pk_bytes).expect("valid generated signing pk");
    let key_id = public.key_id();
    let secret = SigningSecretKey::from_bytes(&sk_bytes)
        .expect("valid generated signing sk")
        .with_key_id(key_id);

    SigningKeyPair { public, secret }
}

fn derive_dek(
    x_ss: &[u8; 32],
    ml_ss: &[u8; 32],
    x_eph_pk: &[u8; 32],
    x_rec_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x_ss);
    ikm[32..].copy_from_slice(ml_ss);

    let mut info = Vec::with_capacity(KEM_DOMAIN_INFO.len() + 64);
    info.extend_from_slice(KEM_DOMAIN_INFO);
    info.extend_from_slice(x_eph_pk);
    info.extend_from_slice(x_rec_pk);

    let hk = Hkdf::<Sha256>::new(None, ikm.as_ref());
    let mut dek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, dek.as_mut())
        .map_err(|_| CryptoError::InternalError)?;
    Ok(dek)
}

pub fn encrypt_v1(
    plaintext: &[u8],
    recipient_pk: &EncryptionPublicKey,
    user_aad: &[u8],
) -> Result<Vec<u8>> {
    let mut rng = OsRng;

    // 1. Ephemeral X25519
    let x_rec_pk = X25519PublicKey::from(recipient_pk.x25519_bytes());
    let x_eph_sk = EphemeralSecret::random_from_rng(&mut rng);
    let x_eph_pk = X25519PublicKey::from(&x_eph_sk);
    let x_ss = x_eph_sk.diffie_hellman(&x_rec_pk);

    // 2. ML-KEM-768 encapsulation
    let ml_ek_arr = Encoded::<ml_kem::kem::EncapsulationKey<MlKem768Params>>::try_from(
        recipient_pk.mlkem_bytes(),
    )
    .map_err(|_| CryptoError::InvalidInput)?;
    let ml_ek = ml_kem::kem::EncapsulationKey::<MlKem768Params>::from_bytes(&ml_ek_arr);
    let (ml_ct, ml_ss) = ml_ek
        .encapsulate(&mut rng)
        .map_err(|_| CryptoError::InternalError)?;

    // 3. Combine shared secrets via HKDF-SHA256
    let mut ml_ss_bytes = Zeroizing::new([0u8; 32]);
    ml_ss_bytes.copy_from_slice(ml_ss.as_slice());
    let dek = derive_dek(
        x_ss.as_bytes(),
        &ml_ss_bytes,
        x_eph_pk.as_bytes(),
        x_rec_pk.as_bytes(),
    )?;

    // 4. Build versioned envelope header & bind it into AES-256-GCM AAD
    let header = EnvelopeHeader::new(VERSION_V1, SUITE_V1, FLAG_ENCRYPTED, recipient_pk.key_id());
    let header_bytes = header.encode();

    let mut full_aad = Vec::with_capacity(HEADER_LEN + user_aad.len());
    full_aad.extend_from_slice(&header_bytes);
    full_aad.extend_from_slice(user_aad);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| CryptoError::InternalError)?;
    let aead_ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &full_aad,
            },
        )
        .map_err(|_| CryptoError::InternalError)?;

    // 5. Assemble envelope
    let ml_ct_bytes: &[u8] = ml_ct.as_slice();
    let mut out =
        Vec::with_capacity(HEADER_LEN + X25519_PK_LEN + ml_ct_bytes.len() + NONCE_LEN + aead_ct.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(x_eph_pk.as_bytes());
    out.extend_from_slice(ml_ct_bytes);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&aead_ct);

    Ok(out)
}

pub fn decrypt_v1(
    header_bytes: &[u8; HEADER_LEN],
    payload: &[u8],
    recipient_sk: &EncryptionSecretKey,
    user_aad: &[u8],
) -> Result<Vec<u8>> {
    let min_len = X25519_PK_LEN + MLKEM768_CT_LEN + NONCE_LEN + 16;
    if payload.len() < min_len {
        return Err(CryptoError::InvalidInput);
    }

    let (x_eph_slice, rest) = payload.split_at(X25519_PK_LEN);
    let (ml_ct_slice, rest) = rest.split_at(MLKEM768_CT_LEN);
    let (nonce_slice, aead_ct) = rest.split_at(NONCE_LEN);

    let mut x_eph_arr = [0u8; 32];
    x_eph_arr.copy_from_slice(x_eph_slice);
    let x_eph_pk = X25519PublicKey::from(x_eph_arr);

    let x_rec_sk = X25519StaticSecret::from(recipient_sk.x25519_bytes());
    let x_rec_pk = X25519PublicKey::from(&x_rec_sk);
    let x_ss = x_rec_sk.diffie_hellman(&x_eph_pk);

    let ml_dk_arr = Encoded::<ml_kem::kem::DecapsulationKey<MlKem768Params>>::try_from(
        recipient_sk.mlkem_bytes(),
    )
    .map_err(|_| CryptoError::InvalidInput)?;
    let ml_dk = ml_kem::kem::DecapsulationKey::<MlKem768Params>::from_bytes(&ml_dk_arr);

    let ml_ct = ml_kem::Ciphertext::<MlKem768>::try_from(ml_ct_slice)
        .map_err(|_| CryptoError::InvalidInput)?;
    let ml_ss = ml_dk
        .decapsulate(&ml_ct)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut ml_ss_bytes = Zeroizing::new([0u8; 32]);
    ml_ss_bytes.copy_from_slice(ml_ss.as_slice());

    let dek = derive_dek(
        x_ss.as_bytes(),
        &ml_ss_bytes,
        x_eph_pk.as_bytes(),
        x_rec_pk.as_bytes(),
    )?;

    let mut full_aad = Vec::with_capacity(HEADER_LEN + user_aad.len());
    full_aad.extend_from_slice(header_bytes);
    full_aad.extend_from_slice(user_aad);

    let cipher = Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| CryptoError::InternalError)?;
    let nonce = Nonce::from_slice(nonce_slice);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: aead_ct,
                aad: &full_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn build_signing_transcript(header_bytes: &[u8; HEADER_LEN], message: &[u8]) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(SIG_DOMAIN_PREFIX.len() + HEADER_LEN + message.len());
    transcript.extend_from_slice(SIG_DOMAIN_PREFIX);
    transcript.extend_from_slice(header_bytes);
    transcript.extend_from_slice(message);
    transcript
}

pub fn sign_v1(message: &[u8], signing_sk: &SigningSecretKey) -> Result<Vec<u8>> {
    let ed_sk = Ed25519SigningKey::from_bytes(&signing_sk.ed25519_bytes());

    let ml_sk_encoded = ml_dsa::EncodedSigningKey::<MlDsa65>::try_from(signing_sk.mldsa_bytes())
        .map_err(|_| CryptoError::InvalidInput)?;
    let ml_sk = MlDsaSigningKey::<MlDsa65>::decode(&ml_sk_encoded);

    let header = EnvelopeHeader::new(VERSION_V1, SUITE_V1, FLAG_SIGNED, signing_sk.key_id());
    let header_bytes = header.encode();
    let transcript = build_signing_transcript(&header_bytes, message);

    let ed_sig = ed_sk.sign(&transcript);
    let ml_sig = ml_sk
        .sign_deterministic(&transcript, &[])
        .map_err(|_| CryptoError::InternalError)?;
    let ml_sig_bytes = ml_sig.encode();

    let mut out = Vec::with_capacity(HEADER_LEN + ED25519_SIG_LEN + ml_sig_bytes.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ed_sig.to_bytes());
    out.extend_from_slice(&ml_sig_bytes);

    Ok(out)
}

pub fn verify_v1(
    header_bytes: &[u8; HEADER_LEN],
    payload: &[u8],
    message: &[u8],
    verifying_pk: &SigningPublicKey,
) -> Result<()> {
    if payload.len() != ED25519_SIG_LEN + MLDSA65_SIG_LEN {
        return Err(CryptoError::InvalidInput);
    }

    let (ed_sig_slice, ml_sig_slice) = payload.split_at(ED25519_SIG_LEN);

    let ed_vk = Ed25519VerifyingKey::from_bytes(&verifying_pk.ed25519_bytes())
        .map_err(|_| CryptoError::InvalidInput)?;
    let ed_sig = Ed25519Signature::from_slice(ed_sig_slice)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let ml_vk_encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(verifying_pk.mldsa_bytes())
        .map_err(|_| CryptoError::InvalidInput)?;
    let ml_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&ml_vk_encoded);

    let ml_sig_encoded = ml_dsa::EncodedSignature::<MlDsa65>::try_from(ml_sig_slice)
        .map_err(|_| CryptoError::InvalidInput)?;
    let ml_sig = MlDsaSignature::<MlDsa65>::decode(&ml_sig_encoded)
        .ok_or(CryptoError::AuthenticationFailed)?;

    let transcript = build_signing_transcript(header_bytes, message);

    ed_vk
        .verify(&transcript, &ed_sig)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    ml_vk
        .verify_with_context(&transcript, &[], &ml_sig)
        .then_some(())
        .ok_or(CryptoError::AuthenticationFailed)
}
