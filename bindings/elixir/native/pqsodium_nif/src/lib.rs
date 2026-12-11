use rustler::{Atom, Binary, Env, NewBinary, NifResult, Term};

use pqsodium_core::{
    decrypt as core_decrypt, decrypt_with_keyring, encrypt as core_encrypt,
    generate_encryption_keypair as core_gen_enc, generate_signing_keypair as core_gen_sig,
    sign as core_sign, verify as core_verify, CryptoError, EncryptionPublicKey,
    EncryptionSecretKey, KeyRing, SigningPublicKey, SigningSecretKey,
};

mod atoms {
    rustler::atoms! {
        ok,
        error,
        invalid_input,
        authentication_failed,
        unsupported_version,
        unsupported_suite,
        key_not_found,
        internal_error
    }
}

fn map_err(err: CryptoError) -> Atom {
    match err {
        CryptoError::InvalidInput => atoms::invalid_input(),
        CryptoError::AuthenticationFailed => atoms::authentication_failed(),
        CryptoError::UnsupportedVersion(_) => atoms::unsupported_version(),
        CryptoError::UnsupportedSuite(_) => atoms::unsupported_suite(),
        CryptoError::KeyNotFound => atoms::key_not_found(),
        CryptoError::InternalError => atoms::internal_error(),
    }
}

fn to_binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    let mut bin = NewBinary::new(env, bytes.len());
    bin.as_mut_slice().copy_from_slice(bytes);
    bin.into()
}

#[rustler::nif]
fn generate_encryption_keypair<'a>(env: Env<'a>) -> (Binary<'a>, Binary<'a>) {
    let kp = core_gen_enc();
    (
        to_binary(env, kp.public.as_bytes()),
        to_binary(env, kp.secret.as_bytes()),
    )
}

#[rustler::nif]
fn generate_signing_keypair<'a>(env: Env<'a>) -> (Binary<'a>, Binary<'a>) {
    let kp = core_gen_sig();
    (
        to_binary(env, kp.public.as_bytes()),
        to_binary(env, kp.secret.as_bytes()),
    )
}

#[rustler::nif(schedule = "DirtyCpu")]
fn encrypt<'a>(
    env: Env<'a>,
    plaintext: Binary,
    recipient_pk: Binary,
    aad: Binary,
) -> NifResult<(Atom, Term<'a>)> {
    let pk = match EncryptionPublicKey::from_bytes(recipient_pk.as_slice()) {
        Ok(k) => k,
        Err(e) => return Ok((atoms::error(), map_err(e).to_term(env))),
    };
    match core_encrypt(plaintext.as_slice(), &pk, aad.as_slice()) {
        Ok(ct) => Ok((atoms::ok(), to_binary(env, &ct).to_term(env))),
        Err(e) => Ok((atoms::error(), map_err(e).to_term(env))),
    }
}

#[rustler::nif(schedule = "DirtyCpu")]
fn decrypt<'a>(
    env: Env<'a>,
    ciphertext: Binary,
    recipient_sk_or_list: Term<'a>,
    aad: Binary,
) -> NifResult<(Atom, Term<'a>)> {
    if let Ok(sk_bin) = recipient_sk_or_list.decode::<Binary>() {
        let sk = match EncryptionSecretKey::from_bytes(sk_bin.as_slice()) {
            Ok(k) => k,
            Err(e) => return Ok((atoms::error(), map_err(e).to_term(env))),
        };
        return match core_decrypt(ciphertext.as_slice(), &sk, aad.as_slice()) {
            Ok(pt) => Ok((atoms::ok(), to_binary(env, &pt).to_term(env))),
            Err(e) => Ok((atoms::error(), map_err(e).to_term(env))),
        };
    }

    if let Ok(sk_list) = recipient_sk_or_list.decode::<Vec<Binary>>() {
        let mut ring = KeyRing::new();
        for sk_bin in sk_list {
            let sk = match EncryptionSecretKey::from_bytes(sk_bin.as_slice()) {
                Ok(k) => k,
                Err(e) => return Ok((atoms::error(), map_err(e).to_term(env))),
            };
            ring.add_key(sk);
        }
        return match decrypt_with_keyring(ciphertext.as_slice(), &ring, aad.as_slice()) {
            Ok(pt) => Ok((atoms::ok(), to_binary(env, &pt).to_term(env))),
            Err(e) => Ok((atoms::error(), map_err(e).to_term(env))),
        };
    }

    Ok((atoms::error(), atoms::invalid_input().to_term(env)))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn sign<'a>(env: Env<'a>, message: Binary, signing_sk: Binary) -> NifResult<(Atom, Term<'a>)> {
    let sk = match SigningSecretKey::from_bytes(signing_sk.as_slice()) {
        Ok(k) => k,
        Err(e) => return Ok((atoms::error(), map_err(e).to_term(env))),
    };
    match core_sign(message.as_slice(), &sk) {
        Ok(sig) => Ok((atoms::ok(), to_binary(env, &sig).to_term(env))),
        Err(e) => Ok((atoms::error(), map_err(e).to_term(env))),
    }
}

#[rustler::nif(schedule = "DirtyCpu")]
fn verify(message: Binary, signature: Binary, verifying_pk: Binary) -> bool {
    let Ok(pk) = SigningPublicKey::from_bytes(verifying_pk.as_slice()) else {
        return false;
    };
    core_verify(message.as_slice(), signature.as_slice(), &pk).is_ok()
}

rustler::init!("Elixir.PQSodium");
