import { POLYVAL } from "../algo/cipher/gcm-siv.algo";

const BLOCK_SIZE = 16;
const TAG_LENGTH = 16;

// --- Raw AES-ECB (same pattern as aes-gcm.ts for self-containment) ---

const SBOX: number[] = [];
const SUB_MIX_0: number[] = [];
const SUB_MIX_1: number[] = [];
const SUB_MIX_2: number[] = [];
const SUB_MIX_3: number[] = [];

const d: number[] = [];
for (let i = 0; i < 256; i++) {
  d[i] = i < 128 ? i << 1 : (i << 1) ^ 0x11b;
}

let x = 0;
let xi = 0;
for (let i = 0; i < 256; i++) {
  let sx = xi ^ (xi << 1) ^ (xi << 2) ^ (xi << 3) ^ (xi << 4);
  sx = (sx >>> 8) ^ (sx & 0xff) ^ 0x63;
  SBOX[x] = sx;

  const x2 = d[x];
  const x4 = d[x2];
  const x8 = d[x4];

  let t = (d[sx] * 0x101) ^ (sx * 0x1010100);
  SUB_MIX_0[x] = (t << 24) | (t >>> 8);
  SUB_MIX_1[x] = (t << 16) | (t >>> 16);
  SUB_MIX_2[x] = (t << 8) | (t >>> 24);
  SUB_MIX_3[x] = t;

  if (!x) {
    x = xi = 1;
  } else {
    x = x2 ^ d[d[d[x8 ^ x2]]];
    xi ^= d[d[xi]];
  }
}

const RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function expandKey(key: Uint8Array): number[] {
  const nk = key.length / 4;
  const nRounds = nk + 6;
  const keyWords: number[] = [];
  for (let i = 0; i < nk; i++) {
    keyWords[i] =
      (key[i * 4] << 24) | (key[i * 4 + 1] << 16) | (key[i * 4 + 2] << 8) | key[i * 4 + 3];
  }
  const ksRows = (nRounds + 1) * 4;
  const keySchedule: number[] = [];
  let t: number;
  for (let ksRow = 0; ksRow < ksRows; ksRow++) {
    if (ksRow < nk) {
      keySchedule[ksRow] = keyWords[ksRow];
    } else {
      t = keySchedule[ksRow - 1];
      if (!(ksRow % nk)) {
        t = (t << 8) | (t >>> 24);
        t =
          (SBOX[t >>> 24] << 24) |
          (SBOX[(t >>> 16) & 0xff] << 16) |
          (SBOX[(t >>> 8) & 0xff] << 8) |
          SBOX[t & 0xff];
        t ^= RCON[(ksRow / nk) | 0] << 24;
      } else if (nk > 6 && ksRow % nk === 4) {
        t =
          (SBOX[t >>> 24] << 24) |
          (SBOX[(t >>> 16) & 0xff] << 16) |
          (SBOX[(t >>> 8) & 0xff] << 8) |
          SBOX[t & 0xff];
      }
      keySchedule[ksRow] = keySchedule[ksRow - nk] ^ t;
    }
  }
  return keySchedule;
}

function aesEncryptBlock(
  block: Uint8Array,
  keySchedule: number[],
  nRounds: number,
): void {
  const s0 =
    ((block[0] << 24) | (block[1] << 16) | (block[2] << 8) | block[3]) ^ keySchedule[0];
  const s1 =
    ((block[4] << 24) | (block[5] << 16) | (block[6] << 8) | block[7]) ^ keySchedule[1];
  const s2 =
    ((block[8] << 24) | (block[9] << 16) | (block[10] << 8) | block[11]) ^ keySchedule[2];
  const s3 =
    ((block[12] << 24) | (block[13] << 16) | (block[14] << 8) | block[15]) ^ keySchedule[3];

  let a = s0, b = s1, c = s2, e = s3;
  let ksRow = 4;

  for (let round = 1; round < nRounds; round++) {
    const t0 =
      SUB_MIX_0[a >>> 24] ^
      SUB_MIX_1[(b >>> 16) & 0xff] ^
      SUB_MIX_2[(c >>> 8) & 0xff] ^
      SUB_MIX_3[e & 0xff] ^
      keySchedule[ksRow++];
    const t1 =
      SUB_MIX_0[b >>> 24] ^
      SUB_MIX_1[(c >>> 16) & 0xff] ^
      SUB_MIX_2[(e >>> 8) & 0xff] ^
      SUB_MIX_3[a & 0xff] ^
      keySchedule[ksRow++];
    const t2 =
      SUB_MIX_0[c >>> 24] ^
      SUB_MIX_1[(e >>> 16) & 0xff] ^
      SUB_MIX_2[(a >>> 8) & 0xff] ^
      SUB_MIX_3[b & 0xff] ^
      keySchedule[ksRow++];
    const t3 =
      SUB_MIX_0[e >>> 24] ^
      SUB_MIX_1[(a >>> 16) & 0xff] ^
      SUB_MIX_2[(b >>> 8) & 0xff] ^
      SUB_MIX_3[c & 0xff] ^
      keySchedule[ksRow++];
    a = t0;
    b = t1;
    c = t2;
    e = t3;
  }

  const u0 =
    ((SBOX[a >>> 24] << 24) |
      (SBOX[(b >>> 16) & 0xff] << 16) |
      (SBOX[(c >>> 8) & 0xff] << 8) |
      SBOX[e & 0xff]) ^
    keySchedule[ksRow++];
  const u1 =
    ((SBOX[b >>> 24] << 24) |
      (SBOX[(c >>> 16) & 0xff] << 16) |
      (SBOX[(e >>> 8) & 0xff] << 8) |
      SBOX[a & 0xff]) ^
    keySchedule[ksRow++];
  const u2 =
    ((SBOX[c >>> 24] << 24) |
      (SBOX[(e >>> 16) & 0xff] << 16) |
      (SBOX[(a >>> 8) & 0xff] << 8) |
      SBOX[b & 0xff]) ^
    keySchedule[ksRow++];
  const u3 =
    ((SBOX[e >>> 24] << 24) |
      (SBOX[(a >>> 16) & 0xff] << 16) |
      (SBOX[(b >>> 8) & 0xff] << 8) |
      SBOX[c & 0xff]) ^
    keySchedule[ksRow];

  block[0] = (u0 >>> 24) & 0xff;
  block[1] = (u0 >>> 16) & 0xff;
  block[2] = (u0 >>> 8) & 0xff;
  block[3] = u0 & 0xff;
  block[4] = (u1 >>> 24) & 0xff;
  block[5] = (u1 >>> 16) & 0xff;
  block[6] = (u1 >>> 8) & 0xff;
  block[7] = u1 & 0xff;
  block[8] = (u2 >>> 24) & 0xff;
  block[9] = (u2 >>> 16) & 0xff;
  block[10] = (u2 >>> 8) & 0xff;
  block[11] = u2 & 0xff;
  block[12] = (u3 >>> 24) & 0xff;
  block[13] = (u3 >>> 16) & 0xff;
  block[14] = (u3 >>> 8) & 0xff;
  block[15] = u3 & 0xff;
}

// --- GCM-SIV helpers ---

function getNRounds(key: Uint8Array): number {
  return key.length / 4 + 6;
}

function aesEcb(keySchedule: number[], nRounds: number, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(input);
  aesEncryptBlock(out, keySchedule, nRounds);
  return out;
}

function incrementCounter(counter: Uint8Array): void {
  for (let i = 15; i >= 0; i--) {
    if (++counter[i] !== 0) break;
  }
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function deriveKey(
  keySchedule: number[],
  nRounds: number,
  nonce: Uint8Array,
  mask: number,
): Uint8Array {
  const block = new Uint8Array(BLOCK_SIZE);
  block.set(nonce);
  block[15] = mask;
  return aesEcb(keySchedule, nRounds, block);
}

function deriveMessageKey(
  keySchedule: number[],
  nRounds: number,
  siv: Uint8Array,
): Uint8Array {
  const key = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    key[i] = siv[i] ^ siv[BLOCK_SIZE + i];
  }
  return aesEcb(keySchedule, nRounds, key);
}

// --- Public API ---

export function aesGcmSivEncrypt(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  const keySchedule = expandKey(key);
  const nRounds = getNRounds(key);

  // Derive mask key and nonce key
  const maskKey = deriveKey(keySchedule, nRounds, nonce, 0x80);
  const nonceMask = deriveKey(keySchedule, nRounds, nonce, 0x00);

  // Compute POLYVAL hash
  const polyval = new POLYVAL(maskKey);
  polyval.update(data);
  const hash = polyval.digest();

  // XOR with nonce mask and encrypt to get tag
  for (let i = 0; i < BLOCK_SIZE; i++) {
    hash[i] ^= nonceMask[i];
  }
  const tag = aesEcb(keySchedule, nRounds, hash);

  // SIV = hash || tag (nonce || tag)
  const siv = new Uint8Array(32);
  siv.set(nonce);
  siv.set(tag, BLOCK_SIZE);

  // Derive message key from SIV
  const msgKeySchedule = expandKey(deriveMessageKey(keySchedule, nRounds, siv));
  const msgNRounds = 10;

  // CTR encryption
  const counter = new Uint8Array(BLOCK_SIZE);
  counter.set(siv.slice(0, BLOCK_SIZE));
  counter[BLOCK_SIZE - 1] = 1;

  const ciphertext = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += BLOCK_SIZE) {
    const keystream = aesEcb(msgKeySchedule, msgNRounds, counter);
    const len = Math.min(BLOCK_SIZE, data.length - i);
    for (let j = 0; j < len; j++) {
      ciphertext[i + j] = data[i + j] ^ keystream[j];
    }
    incrementCounter(counter);
  }

  // Return ciphertext || tag (last 16 bytes of SIV)
  const result = new Uint8Array(ciphertext.length + TAG_LENGTH);
  result.set(ciphertext, 0);
  result.set(siv.slice(BLOCK_SIZE), ciphertext.length);
  return result;
}

export function aesGcmSivDecrypt(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  if (data.length < TAG_LENGTH) {
    throw new Error("AES-GCM-SIV: input too short");
  }

  const ciphertext = data.slice(0, data.length - TAG_LENGTH);
  const receivedTag = data.slice(data.length - TAG_LENGTH);

  const keySchedule = expandKey(key);
  const nRounds = getNRounds(key);

  // Reconstruct SIV from nonce and received tag
  const siv = new Uint8Array(32);
  siv.set(nonce);
  siv.set(receivedTag, BLOCK_SIZE);

  // Derive message key from SIV
  const msgKeySchedule = expandKey(deriveMessageKey(keySchedule, nRounds, siv));
  const msgNRounds = 10;

  // CTR decryption
  const counter = new Uint8Array(BLOCK_SIZE);
  counter.set(siv.slice(0, BLOCK_SIZE));
  counter[BLOCK_SIZE - 1] = 1;

  const plaintext = new Uint8Array(ciphertext.length);
  for (let i = 0; i < ciphertext.length; i += BLOCK_SIZE) {
    const keystream = aesEcb(msgKeySchedule, msgNRounds, counter);
    const len = Math.min(BLOCK_SIZE, ciphertext.length - i);
    for (let j = 0; j < len; j++) {
      plaintext[i + j] = ciphertext[i + j] ^ keystream[j];
    }
    incrementCounter(counter);
  }

  // Verify tag
  const maskKey = deriveKey(keySchedule, nRounds, nonce, 0x80);
  const nonceMask = deriveKey(keySchedule, nRounds, nonce, 0x00);

  const polyval = new POLYVAL(maskKey);
  polyval.update(plaintext);
  const hash = polyval.digest();

  for (let i = 0; i < BLOCK_SIZE; i++) {
    hash[i] ^= nonceMask[i];
  }
  const computedTag = aesEcb(keySchedule, nRounds, hash);

  if (!constantTimeEqual(computedTag, receivedTag)) {
    throw new Error("AES-GCM-SIV: authentication failed");
  }

  return plaintext;
}
