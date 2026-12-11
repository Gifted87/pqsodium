use napi::bindgen_prelude::*;
use napi_derive::napi;

use pqsodium_core::{
    decrypt as core_decrypt, decrypt_with_keyring, encrypt as core_encrypt,
    generate_encryption_keypair as core_gen_enc, generate_signing_keypair as core_gen_sig,
    sign as core_sign, verify as core_verify, EncryptionPublicKey, EncryptionSecretKey, KeyRing,
    SigningPublicKey, SigningSecretKey,
};

fn to_napi_err(err: pqsodium_core::CryptoError) -> Error {
    Error::new(Status::GenericFailure, err.to_string())
}

#[napi(object)]
pub struct KeyPair {
    pub public_key: Buffer,
    pub secret_key: Buffer,
}

#[napi(js_name = "KeyRing")]
pub struct JsKeyRing {
    inner: KeyRing,
}

#[napi]
impl JsKeyRing {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: KeyRing::new(),
        }
    }

    #[napi]
    pub fn add_key(&mut self, secret_key: Buffer, public_key: Option<Buffer>) -> Result<()> {
        let mut sk = EncryptionSecretKey::from_bytes(&secret_key).map_err(to_napi_err)?;
        if let Some(pk_buf) = public_key {
            let pk = EncryptionPublicKey::from_bytes(&pk_buf).map_err(to_napi_err)?;
            sk = sk.with_key_id(pk.key_id());
        }
        self.inner.add_key(sk);
        Ok(())
    }
}

#[napi]
pub fn generate_encryption_keypair() -> KeyPair {
    let kp = core_gen_enc();
    KeyPair {
        public_key: kp.public.as_bytes().to_vec().into(),
        secret_key: kp.secret.as_bytes().to_vec().into(),
    }
}

#[napi]
pub fn generate_signing_keypair() -> KeyPair {
    let kp = core_gen_sig();
    KeyPair {
        public_key: kp.public.as_bytes().to_vec().into(),
        secret_key: kp.secret.as_bytes().to_vec().into(),
    }
}

#[napi]
pub fn encrypt(
    plaintext: Buffer,
    recipient_public_key: Buffer,
    associated_data: Option<Buffer>,
) -> Result<Buffer> {
    let pk = EncryptionPublicKey::from_bytes(&recipient_public_key).map_err(to_napi_err)?;
    let aad = associated_data.as_deref().unwrap_or(&[]);
    let ct = core_encrypt(&plaintext, &pk, aad).map_err(to_napi_err)?;
    Ok(ct.into())
}

#[napi]
pub fn decrypt(
    ciphertext: Buffer,
    recipient_secret_key: Either<Buffer, &JsKeyRing>,
    associated_data: Option<Buffer>,
) -> Result<Buffer> {
    let aad = associated_data.as_deref().unwrap_or(&[]);
    let pt = match recipient_secret_key {
        Either::A(sk_buf) => {
            let sk = EncryptionSecretKey::from_bytes(&sk_buf).map_err(to_napi_err)?;
            core_decrypt(&ciphertext, &sk, aad).map_err(to_napi_err)?
        }
        Either::B(ring) => {
            decrypt_with_keyring(&ciphertext, &ring.inner, aad).map_err(to_napi_err)?
        }
    };
    Ok(pt.into())
}

#[napi]
pub fn sign(message: Buffer, signing_secret_key: Buffer) -> Result<Buffer> {
    let sk = SigningSecretKey::from_bytes(&signing_secret_key).map_err(to_napi_err)?;
    let sig = core_sign(&message, &sk).map_err(to_napi_err)?;
    Ok(sig.into())
}

#[napi]
pub fn verify(message: Buffer, signature: Buffer, verifying_public_key: Buffer) -> Result<bool> {
    let pk = SigningPublicKey::from_bytes(&verifying_public_key).map_err(to_napi_err)?;
    Ok(core_verify(&message, &signature, &pk).is_ok())
}
