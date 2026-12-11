import ctypes
import os
from ctypes import POINTER, byref, c_int32, c_size_t, c_uint8
import pqsodium

DLL_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "target", "release", "pqsodium_ffi.dll")
)

class PqBuffer(ctypes.Structure):
    _fields_ = [("data", POINTER(c_uint8)), ("len", c_size_t)]

lib = ctypes.CDLL(DLL_PATH)
lib.pqsodium_buffer_free.argtypes = [PqBuffer]
lib.pqsodium_buffer_free.restype = None

lib.pqsodium_keygen_encryption.argtypes = [POINTER(PqBuffer), POINTER(PqBuffer)]
lib.pqsodium_keygen_encryption.restype = c_int32

lib.pqsodium_keygen_signing.argtypes = [POINTER(PqBuffer), POINTER(PqBuffer)]
lib.pqsodium_keygen_signing.restype = c_int32

lib.pqsodium_encrypt.argtypes = [
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(PqBuffer),
]
lib.pqsodium_encrypt.restype = c_int32

lib.pqsodium_decrypt.argtypes = [
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(PqBuffer),
]
lib.pqsodium_decrypt.restype = c_int32

lib.pqsodium_sign.argtypes = [
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(PqBuffer),
]
lib.pqsodium_sign.restype = c_int32

lib.pqsodium_verify.argtypes = [
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
    POINTER(c_uint8), c_size_t,
]
lib.pqsodium_verify.restype = c_int32


def buf_to_bytes(buf: PqBuffer) -> bytes:
    try:
        return bytes(ctypes.string_at(buf.data, buf.len))
    finally:
        lib.pqsodium_buffer_free(buf)


def as_ptr(data: bytes):
    if not data:
        return None, 0
    arr = (c_uint8 * len(data)).from_buffer_copy(data)
    return arr, len(data)


def test_python_to_c_ffi_interop():
    # 1. Encrypt & Sign in Python -> Decrypt & Verify via C-ABI FFI
    enc_pk, enc_sk = pqsodium.generate_encryption_keypair()
    sig_pk, sig_sk = pqsodium.generate_signing_keypair()

    msg = b"hello from python to C ABI"
    aad = b"aad-interop"
    ct = pqsodium.encrypt(msg, enc_pk, aad)
    sig = pqsodium.sign(msg, sig_sk)

    ct_p, ct_l = as_ptr(ct)
    sk_p, sk_l = as_ptr(enc_sk)
    aad_p, aad_l = as_ptr(aad)
    out = PqBuffer()
    rc = lib.pqsodium_decrypt(ct_p, ct_l, sk_p, sk_l, aad_p, aad_l, byref(out))
    assert rc == 0, f"C FFI decrypt failed: {rc}"
    assert buf_to_bytes(out) == msg

    msg_p, msg_l = as_ptr(msg)
    sig_p, sig_l = as_ptr(sig)
    spk_p, spk_l = as_ptr(sig_pk)
    rc_v = lib.pqsodium_verify(msg_p, msg_l, sig_p, sig_l, spk_p, spk_l)
    assert rc_v == 0, f"C FFI verify failed: {rc_v}"

    # 2. Keygen, Encrypt & Sign in C-ABI FFI -> Decrypt & Verify in Python
    c_enc_pk, c_enc_sk = PqBuffer(), PqBuffer()
    assert lib.pqsodium_keygen_encryption(byref(c_enc_pk), byref(c_enc_sk)) == 0
    py_enc_pk = buf_to_bytes(c_enc_pk)
    py_enc_sk = buf_to_bytes(c_enc_sk)

    c_sig_pk, c_sig_sk = PqBuffer(), PqBuffer()
    assert lib.pqsodium_keygen_signing(byref(c_sig_pk), byref(c_sig_sk)) == 0
    py_sig_pk = buf_to_bytes(c_sig_pk)
    py_sig_sk = buf_to_bytes(c_sig_sk)

    msg2 = b"hello from C ABI to python"
    aad2 = b"c-aad"
    m2_p, m2_l = as_ptr(msg2)
    epk_p, epk_l = as_ptr(py_enc_pk)
    a2_p, a2_l = as_ptr(aad2)
    ct2_buf = PqBuffer()
    assert lib.pqsodium_encrypt(m2_p, m2_l, epk_p, epk_l, a2_p, a2_l, byref(ct2_buf)) == 0
    ct2 = buf_to_bytes(ct2_buf)

    ssk_p, ssk_l = as_ptr(py_sig_sk)
    sig2_buf = PqBuffer()
    assert lib.pqsodium_sign(m2_p, m2_l, ssk_p, ssk_l, byref(sig2_buf)) == 0
    sig2 = buf_to_bytes(sig2_buf)

    assert pqsodium.decrypt(ct2, py_enc_sk, aad2) == msg2
    assert pqsodium.verify(msg2, sig2, py_sig_pk) is True
