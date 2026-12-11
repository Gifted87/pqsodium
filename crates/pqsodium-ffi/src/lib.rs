use core::slice;
use std::ptr;

use pqsodium_core::{
    decrypt, encrypt, generate_encryption_keypair, generate_signing_keypair, sign, verify,
    CryptoError, EncryptionPublicKey, EncryptionSecretKey, SigningPublicKey, SigningSecretKey,
};
use zeroize::Zeroize;

pub const PQSODIUM_OK: i32 = 0;
pub const PQSODIUM_ERR_INVALID_INPUT: i32 = -1;
pub const PQSODIUM_ERR_AUTH_FAILED: i32 = -2;
pub const PQSODIUM_ERR_UNSUPPORTED: i32 = -3;
pub const PQSODIUM_ERR_INTERNAL: i32 = -4;

#[repr(C)]
pub struct PqBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl PqBuffer {
    fn from_vec(v: Vec<u8>) -> Self {
        let len = v.len();
        let data = if len == 0 {
            ptr::null_mut()
        } else {
            let boxed = v.into_boxed_slice();
            Box::into_raw(boxed) as *mut u8
        };
        Self { data, len }
    }
}

fn map_err(err: CryptoError) -> i32 {
    match err {
        CryptoError::InvalidInput => PQSODIUM_ERR_INVALID_INPUT,
        CryptoError::AuthenticationFailed | CryptoError::KeyNotFound => PQSODIUM_ERR_AUTH_FAILED,
        CryptoError::UnsupportedVersion(_) | CryptoError::UnsupportedSuite(_) => {
            PQSODIUM_ERR_UNSUPPORTED
        }
        CryptoError::InternalError => PQSODIUM_ERR_INTERNAL,
    }
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(PQSODIUM_ERR_INVALID_INPUT);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

/// Free a buffer allocated by pqsodium (zeroizing its contents first).
#[no_mangle]
pub unsafe extern "C" fn pqsodium_buffer_free(buf: PqBuffer) {
    if !buf.data.is_null() && buf.len > 0 {
        let slice_ptr = ptr::slice_from_raw_parts_mut(buf.data, buf.len);
        let mut boxed = Box::from_raw(slice_ptr);
        boxed.zeroize();
    }
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_keygen_encryption(
    pk_out: *mut PqBuffer,
    sk_out: *mut PqBuffer,
) -> i32 {
    if pk_out.is_null() || sk_out.is_null() {
        return PQSODIUM_ERR_INVALID_INPUT;
    }
    let kp = generate_encryption_keypair();
    *pk_out = PqBuffer::from_vec(kp.public.as_bytes().to_vec());
    *sk_out = PqBuffer::from_vec(kp.secret.as_bytes().to_vec());
    PQSODIUM_OK
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_keygen_signing(
    pk_out: *mut PqBuffer,
    sk_out: *mut PqBuffer,
) -> i32 {
    if pk_out.is_null() || sk_out.is_null() {
        return PQSODIUM_ERR_INVALID_INPUT;
    }
    let kp = generate_signing_keypair();
    *pk_out = PqBuffer::from_vec(kp.public.as_bytes().to_vec());
    *sk_out = PqBuffer::from_vec(kp.secret.as_bytes().to_vec());
    PQSODIUM_OK
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_encrypt(
    pt_ptr: *const u8,
    pt_len: usize,
    pk_ptr: *const u8,
    pk_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out: *mut PqBuffer,
) -> i32 {
    if out.is_null() {
        return PQSODIUM_ERR_INVALID_INPUT;
    }
    let pt = match slice_from_raw(pt_ptr, pt_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pk_bytes = match slice_from_raw(pk_ptr, pk_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let aad = match slice_from_raw(aad_ptr, aad_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pk = match EncryptionPublicKey::from_bytes(pk_bytes) {
        Ok(k) => k,
        Err(e) => return map_err(e),
    };
    match encrypt(pt, &pk, aad) {
        Ok(ct) => {
            *out = PqBuffer::from_vec(ct);
            PQSODIUM_OK
        }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_decrypt(
    ct_ptr: *const u8,
    ct_len: usize,
    sk_ptr: *const u8,
    sk_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out: *mut PqBuffer,
) -> i32 {
    if out.is_null() {
        return PQSODIUM_ERR_INVALID_INPUT;
    }
    let ct = match slice_from_raw(ct_ptr, ct_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sk_bytes = match slice_from_raw(sk_ptr, sk_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let aad = match slice_from_raw(aad_ptr, aad_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sk = match EncryptionSecretKey::from_bytes(sk_bytes) {
        Ok(k) => k,
        Err(e) => return map_err(e),
    };
    match decrypt(ct, &sk, aad) {
        Ok(pt) => {
            *out = PqBuffer::from_vec(pt);
            PQSODIUM_OK
        }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_sign(
    msg_ptr: *const u8,
    msg_len: usize,
    sk_ptr: *const u8,
    sk_len: usize,
    out: *mut PqBuffer,
) -> i32 {
    if out.is_null() {
        return PQSODIUM_ERR_INVALID_INPUT;
    }
    let msg = match slice_from_raw(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sk_bytes = match slice_from_raw(sk_ptr, sk_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sk = match SigningSecretKey::from_bytes(sk_bytes) {
        Ok(k) => k,
        Err(e) => return map_err(e),
    };
    match sign(msg, &sk) {
        Ok(sig) => {
            *out = PqBuffer::from_vec(sig);
            PQSODIUM_OK
        }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn pqsodium_verify(
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    pk_ptr: *const u8,
    pk_len: usize,
) -> i32 {
    let msg = match slice_from_raw(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match slice_from_raw(sig_ptr, sig_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pk_bytes = match slice_from_raw(pk_ptr, pk_len) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pk = match SigningPublicKey::from_bytes(pk_bytes) {
        Ok(k) => k,
        Err(e) => return map_err(e),
    };
    match verify(msg, sig, &pk) {
        Ok(()) => PQSODIUM_OK,
        Err(e) => map_err(e),
    }
}
