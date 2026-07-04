import { expandKeyLE, encryptBlock } from './aes-core';
import { clean, u32 } from './utils';
import { GHASH } from '../algo/cipher/gcm.algo';

const BLOCK_SIZE = 16;
const TAG_LENGTH = 16;

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function inc32(counter: Uint8Array): Uint8Array {
  const out = new Uint8Array(counter);
  for (let i = 15; i >= 12; i--) {
    if (++out[i] !== 0) break;
  }
  return out;
}

function computeTag(
  keySchedule: Uint32Array,
  h: Uint8Array,
  aad: Uint8Array | undefined,
  ciphertext: Uint8Array,
  j0: Uint8Array,
): Uint8Array {
  const ghash = new GHASH(h);
  if (aad && aad.length > 0) {
    ghash.update(aad);
  }
  ghash.update(ciphertext);

  const lenBlock = new Uint8Array(BLOCK_SIZE);
  const aadLen = aad ? aad.length * 8 : 0;
  const ctLen = ciphertext.length * 8;
  new DataView(lenBlock.buffer).setBigUint64(0, BigInt(aadLen));
  new DataView(lenBlock.buffer).setBigUint64(8, BigInt(ctLen));
  ghash.update(lenBlock);

  const s = ghash.digest();

  const encJ0 = new Uint8Array(16);
  encJ0.set(j0);
  encryptBlock(encJ0, keySchedule);

  const tag = new Uint8Array(TAG_LENGTH);
  for (let i = 0; i < TAG_LENGTH; i++) {
    tag[i] = s[i] ^ encJ0[i];
  }
  return tag;
}

/**
 * AES-GCM encrypt
 */
export function aesGcmEncrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const keySchedule = expandKeyLE(key);

  const h = new Uint8Array(BLOCK_SIZE);
  encryptBlock(h, keySchedule);

  const j0 = new Uint8Array(BLOCK_SIZE);
  j0.set(iv);
  j0[15] = 1;

  const ciphertext = new Uint8Array(data.length);
  let ctr = inc32(j0);
  for (let i = 0; i < data.length; i += BLOCK_SIZE) {
    const keystream = new Uint8Array(16);
    keystream.set(ctr);
    encryptBlock(keystream, keySchedule);
    const len = Math.min(BLOCK_SIZE, data.length - i);
    for (let j = 0; j < len; j++) {
      ciphertext[i + j] = data[i + j] ^ keystream[j];
    }
    ctr = inc32(ctr);
  }

  const tag = computeTag(keySchedule, h, aad, ciphertext, j0);

  clean(keySchedule, u32(h), u32(j0));

  const result = new Uint8Array(ciphertext.length + TAG_LENGTH);
  result.set(ciphertext, 0);
  result.set(tag, ciphertext.length);
  return result;
}

/**
 * AES-GCM decrypt
 */
export function aesGcmDecrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (data.length < TAG_LENGTH) {
    throw new Error("AES-GCM: input too short");
  }

  const ciphertext = data.slice(0, data.length - TAG_LENGTH);
  const receivedTag = data.slice(data.length - TAG_LENGTH);

  const keySchedule = expandKeyLE(key);

  const h = new Uint8Array(BLOCK_SIZE);
  encryptBlock(h, keySchedule);

  const j0 = new Uint8Array(BLOCK_SIZE);
  j0.set(iv);
  j0[15] = 1;

  const computedTag = computeTag(keySchedule, h, aad, ciphertext, j0);

  if (!constantTimeEqual(computedTag, receivedTag)) {
    throw new Error("AES-GCM: authentication failed");
  }

  const plaintext = new Uint8Array(ciphertext.length);
  let ctr = inc32(j0);
  for (let i = 0; i < ciphertext.length; i += BLOCK_SIZE) {
    const keystream = new Uint8Array(16);
    keystream.set(ctr);
    encryptBlock(keystream, keySchedule);
    const len = Math.min(BLOCK_SIZE, ciphertext.length - i);
    for (let j = 0; j < len; j++) {
      plaintext[i + j] = ciphertext[i + j] ^ keystream[j];
    }
    ctr = inc32(ctr);
  }

  clean(keySchedule, u32(h), u32(j0));

  return plaintext;
}
