import fs from 'node:fs';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const pqsodium = require('../../bindings/node/index.js');

const [, , mode, filePath] = process.argv;

if (mode === 'verify-and-produce') {
  const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const encSk = Buffer.from(data.enc_sk, 'base64');
  const sigPk = Buffer.from(data.sig_pk, 'base64');
  const msg = Buffer.from(data.msg, 'base64');
  const aad = Buffer.from(data.aad, 'base64');
  const ct = Buffer.from(data.ct, 'base64');
  const sig = Buffer.from(data.sig, 'base64');

  const pt = pqsodium.decrypt(ct, encSk, aad);
  assert.deepEqual(pt, msg);
  assert.equal(pqsodium.verify(msg, sig, sigPk), true);
  console.log('Node.js verified Python ciphertext & signature!');

  // Now produce from Node.js for Python to verify
  const encKp = pqsodium.generateEncryptionKeypair();
  const sigKp = pqsodium.generateSigningKeypair();
  const nodeMsg = Buffer.from('from node to python');
  const nodeAad = Buffer.from('node-aad');
  const nodeCt = pqsodium.encrypt(nodeMsg, encKp.publicKey, nodeAad);
  const nodeSig = pqsodium.sign(nodeMsg, sigKp.secretKey);

  fs.writeFileSync(
    filePath,
    JSON.stringify({
      enc_sk: encKp.secretKey.toString('base64'),
      sig_pk: sigKp.publicKey.toString('base64'),
      msg: nodeMsg.toString('base64'),
      aad: nodeAad.toString('base64'),
      ct: nodeCt.toString('base64'),
      sig: nodeSig.toString('base64'),
    })
  );
  console.log('Node.js produced interop vector.');
}
