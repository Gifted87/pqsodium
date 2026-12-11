import json
import sys
import base64
import pqsodium

mode = sys.argv[1]
path = sys.argv[2]

if mode == "produce":
    enc_pk, enc_sk = pqsodium.generate_encryption_keypair()
    sig_pk, sig_sk = pqsodium.generate_signing_keypair()
    msg = b"cross-language post-quantum message"
    aad = b"interop-v1"
    ct = pqsodium.encrypt(msg, enc_pk, aad)
    sig = pqsodium.sign(msg, sig_sk)
    with open(path, "w") as f:
        json.dump({
            "enc_pk": base64.b64encode(enc_pk).decode(),
            "enc_sk": base64.b64encode(enc_sk).decode(),
            "sig_pk": base64.b64encode(sig_pk).decode(),
            "msg": base64.b64encode(msg).decode(),
            "aad": base64.b64encode(aad).decode(),
            "ct": base64.b64encode(ct).decode(),
            "sig": base64.b64encode(sig).decode(),
        }, f)
    print("Python produced interop vector.")
elif mode == "verify":
    with open(path, "r") as f:
        data = json.load(f)
    enc_sk = base64.b64decode(data["enc_sk"])
    sig_pk = base64.b64decode(data["sig_pk"])
    msg = base64.b64decode(data["msg"])
    aad = base64.b64decode(data["aad"])
    ct = base64.b64decode(data["ct"])
    sig = base64.b64decode(data["sig"])

    pt = pqsodium.decrypt(ct, enc_sk, aad)
    assert pt == msg, f"Decrypted mismatch: {pt}"
    assert pqsodium.verify(msg, sig, sig_pk) is True, "Signature verify failed"
    print("Python verified Node.js ciphertext & signature!")
