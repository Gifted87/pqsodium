import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pqsodium = require('../index.js');

test('encrypt and decrypt roundtrip', () => {
  const { publicKey, secretKey } = pqsodium.generateEncryptionKeypair();
  const pt = Buffer.from('hello from node.js');
  const aad = Buffer.from('ctx:node');
  const ct = pqsodium.encrypt(pt, publicKey, aad);
  const out = pqsodium.decrypt(ct, secretKey, aad);
  assert.deepEqual(out, pt);
});

test('decrypt rejects tampered aad', () => {
  const { publicKey, secretKey } = pqsodium.generateEncryptionKeypair();
  const ct = pqsodium.encrypt(Buffer.from('secret'), publicKey, Buffer.from('a'));
  assert.throws(() => pqsodium.decrypt(ct, secretKey, Buffer.from('b')));
});

test('keyring rotation', () => {
  const kp1 = pqsodium.generateEncryptionKeypair();
  const kp2 = pqsodium.generateEncryptionKeypair();
  const ct1 = pqsodium.encrypt(Buffer.from('v1'), kp1.publicKey);
  const ct2 = pqsodium.encrypt(Buffer.from('v2'), kp2.publicKey);

  const ring = new pqsodium.KeyRing();
  ring.addKey(kp1.secretKey, kp1.publicKey);
  ring.addKey(kp2.secretKey, kp2.publicKey);

  assert.equal(pqsodium.decrypt(ct1, ring).toString(), 'v1');
  assert.equal(pqsodium.decrypt(ct2, ring).toString(), 'v2');
});

test('sign and verify', () => {
  const { publicKey, secretKey } = pqsodium.generateSigningKeypair();
  const msg = Buffer.from('signed payload');
  const sig = pqsodium.sign(msg, secretKey);
  assert.equal(pqsodium.verify(msg, sig, publicKey), true);
  assert.equal(pqsodium.verify(Buffer.from('other'), sig, publicKey), false);
});
