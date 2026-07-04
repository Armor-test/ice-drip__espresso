import { POLYVAL } from "../algo/cipher/gcm-siv.algo";

const BLOCK_SIZE = 16;
const TAG_LENGTH = 16;

// --- AES S-box (endianness-agnostic byte substitution) ---

const SBOX: number[] = [];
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

  if (!x) {
    x = xi = 1;
  } else {
    x = x2 ^ d[d[d[x8 ^ x2]]];
    xi ^= d[d[xi]];
  }
}

// --- LE T-tables for AES encryption (matching noble-ciphers) ---
// These use LE word packing: byte 0 of block → LSB of s0

const LE_T01 = new Uint32Array(256 * 256);
const LE_T23 = new Uint32Array(256 * 256);
const LE_SBOX2 = new Uint16Array(256 * 256);

// Build single-column T-tables first
const T0 = new Uint32Array(256);
const T1 = new Uint32Array(256);
const T2 = new Uint32Array(256);
const T3 = new Uint32Array(256);

function mul2(n: number): number {
  return (n << 1) ^ (0x11b & -(n >> 7));
}

function mul(a: number, b: number): number {
  let res = 0;
  for (; b > 0; b >>= 1) {
    res ^= a & -(b & 1);
    a = mul2(a);
  }
  return res;
}

// Build base T-table entries (MixColumns only)
const T0base = new Uint32Array(256);
const T1base = new Uint32Array(256);
const T2base = new Uint32Array(256);
const T3base = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  T0base[i] = ((mul(i, 3) << 24) | (i << 16) | (i << 8) | mul(i, 2)) >>> 0;
  T1base[i] = (T0base[i] << 8) | (T0base[i] >>> 24);
  T2base[i] = (T0base[i] << 16) | (T0base[i] >>> 16);
  T3base[i] = (T0base[i] << 24) | (T0base[i] >>> 8);
}

// Pre-merged T-tables with SubBytes baked in (matching noble-ciphers)
// Index by raw byte, but look up S-box value first, then MixColumns
for (let i = 0; i < 256; i++) {
  for (let j = 0; j < 256; j++) {
    const idx = i * 256 + j;
    LE_T01[idx] = (T0base[SBOX[i]] ^ T1base[SBOX[j]]) >>> 0;
    LE_T23[idx] = (T2base[SBOX[i]] ^ T3base[SBOX[j]]) >>> 0;
    LE_SBOX2[idx] = (SBOX[i] << 8) | SBOX[j];
  }
}

const xPowers = new Uint8Array(16);
for (let i = 0, xp = 1; i < 16; i++, xp = mul2(xp)) xPowers[i] = xp;

// --- LE AES key expansion (matching noble-ciphers expandKeyLE) ---

const rotr32_8 = (n: number): number => ((n << 24) | (n >>> 8)) >>> 0;

function applySbox(s0: number, s1: number, s2: number, s3: number): number {
  return (
    LE_SBOX2[(s0 & 0xff) | (s1 & 0xff00)] |
    (LE_SBOX2[((s2 >>> 16) & 0xff) | ((s3 >>> 16) & 0xff00)] << 16)
  ) >>> 0;
}

function expandKeyLE(key: Uint8Array): Uint32Array {
  const len = key.length;
  const Nk = len / 4;
  // Copy key bytes into LE u32 words
  const k32 = new Uint32Array(Nk);
  for (let i = 0; i < Nk; i++) {
    k32[i] =
      (key[i * 4]) |
      (key[i * 4 + 1] << 8) |
      (key[i * 4 + 2] << 16) |
      (key[i * 4 + 3] << 24);
  }
  const xk = new Uint32Array(len + 28);
  xk.set(k32);
  for (let i = Nk; i < xk.length; i++) {
    let t = xk[i - 1];
    if (i % Nk === 0) {
      t = applySbox(rotr32_8(t), rotr32_8(t), rotr32_8(t), rotr32_8(t)) ^ xPowers[i / Nk - 1];
    } else if (Nk > 6 && i % Nk === 4) {
      t = applySbox(t, t, t, t);
    }
    xk[i] = (xk[i - Nk] ^ t) >>> 0;
  }
  return xk;
}

// --- LE AES block encrypt (matching noble-ciphers encrypt) ---

function apply0123(
  s0: number, s1: number, s2: number, s3: number,
): number {
  return (
    LE_T01[((s0 << 8) & 0xff00) | ((s1 >>> 8) & 0xff)] ^
    LE_T23[((s2 >>> 8) & 0xff00) | ((s3 >>> 24) & 0xff)]
  ) >>> 0;
}

function encryptLE(
  xk: Uint32Array,
  s0: number, s1: number, s2: number, s3: number,
): { s0: number; s1: number; s2: number; s3: number } {
  let k = 0;
  s0 = (s0 ^ xk[k++]) >>> 0;
  s1 = (s1 ^ xk[k++]) >>> 0;
  s2 = (s2 ^ xk[k++]) >>> 0;
  s3 = (s3 ^ xk[k++]) >>> 0;

  const rounds = xk.length / 4 - 2;
  for (let i = 0; i < rounds; i++) {
    const t0 = (xk[k++] ^ apply0123(s0, s1, s2, s3)) >>> 0;
    const t1 = (xk[k++] ^ apply0123(s1, s2, s3, s0)) >>> 0;
    const t2 = (xk[k++] ^ apply0123(s2, s3, s0, s1)) >>> 0;
    const t3 = (xk[k++] ^ apply0123(s3, s0, s1, s2)) >>> 0;
    s0 = t0; s1 = t1; s2 = t2; s3 = t3;
  }

  // Final round (SubBytes + ShiftRows only, no MixColumns)
  const t0 = (xk[k++] ^ applySbox(s0, s1, s2, s3)) >>> 0;
  const t1 = (xk[k++] ^ applySbox(s1, s2, s3, s0)) >>> 0;
  const t2 = (xk[k++] ^ applySbox(s2, s3, s0, s1)) >>> 0;
  const t3 = (xk[k++] ^ applySbox(s3, s0, s1, s2)) >>> 0;
  return { s0: t0, s1: t1, s2: t2, s3: t3 };
}

// --- LE CTR mode (matching noble-ciphers ctr32 with isLE=true) ---

function ctr32LE(
  xk: Uint32Array,
  counter: Uint8Array,
  src: Uint8Array,
): Uint8Array {
  const dst = new Uint8Array(src.length);
  const c32 = new Uint32Array(counter.buffer, counter.byteOffset, 4);
  // Read counter at position 0 as LE u32
  let ctrNum = c32[0];
  const srcLen = src.length;

  // Process full 16-byte blocks
  let offset = 0;
  // Encrypt first counter block
  let { s0, s1, s2, s3 } = encryptLE(xk, c32[0], c32[1], c32[2], c32[3]);

  while (offset + BLOCK_SIZE <= srcLen) {
    // Write keystream as LE u32 bytes
    dst[offset]      = src[offset]      ^ (s0 & 0xff);
    dst[offset + 1]  = src[offset + 1]  ^ ((s0 >>> 8) & 0xff);
    dst[offset + 2]  = src[offset + 2]  ^ ((s0 >>> 16) & 0xff);
    dst[offset + 3]  = src[offset + 3]  ^ ((s0 >>> 24) & 0xff);
    dst[offset + 4]  = src[offset + 4]  ^ (s1 & 0xff);
    dst[offset + 5]  = src[offset + 5]  ^ ((s1 >>> 8) & 0xff);
    dst[offset + 6]  = src[offset + 6]  ^ ((s1 >>> 16) & 0xff);
    dst[offset + 7]  = src[offset + 7]  ^ ((s1 >>> 24) & 0xff);
    dst[offset + 8]  = src[offset + 8]  ^ (s2 & 0xff);
    dst[offset + 9]  = src[offset + 9]  ^ ((s2 >>> 8) & 0xff);
    dst[offset + 10] = src[offset + 10] ^ ((s2 >>> 16) & 0xff);
    dst[offset + 11] = src[offset + 11] ^ ((s2 >>> 24) & 0xff);
    dst[offset + 12] = src[offset + 12] ^ (s3 & 0xff);
    dst[offset + 13] = src[offset + 13] ^ ((s3 >>> 8) & 0xff);
    dst[offset + 14] = src[offset + 14] ^ ((s3 >>> 16) & 0xff);
    dst[offset + 15] = src[offset + 15] ^ ((s3 >>> 24) & 0xff);

    offset += BLOCK_SIZE;

    // Increment counter and encrypt next block
    ctrNum = (ctrNum + 1) >>> 0;
    c32[0] = ctrNum;
    ({ s0, s1, s2, s3 } = encryptLE(xk, c32[0], c32[1], c32[2], c32[3]));
  }

  // Handle remaining bytes (< 16)
  if (offset < srcLen) {
    const ks = new Uint8Array(16);
    const ks32 = new Uint32Array(ks.buffer);
    ks32[0] = s0; ks32[1] = s1; ks32[2] = s2; ks32[3] = s3;
    for (let i = 0; offset + i < srcLen; i++) {
      dst[offset + i] = src[offset + i] ^ ks[i];
    }
  }

  return dst;
}

// --- GCM-SIV helpers ---

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// Derive authKey and encKey using LE AES (matching noble-ciphers deriveKeys).
// Layout: s0=counter (LE u32), s1..s3 = nonce words (LE u32).
// Output words are written as LE u32 to the derived key bytes.
function deriveKeys(
  xk: Uint32Array,
  keyLength: number,
  nonce: Uint8Array,
): { authKey: Uint8Array; encKey: Uint32Array } {
  const authKey = new Uint8Array(16);
  const encKey = new Uint8Array(keyLength);
  const authKey32 = new Uint32Array(authKey.buffer);
  const encKey32 = new Uint32Array(encKey.buffer);

  // Read nonce as LE u32 words
  const n0 =
    (nonce[0]) | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24);
  const n1 =
    (nonce[4]) | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24);
  const n2 =
    (nonce[8]) | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24);

  // s0 = counter (starts at 0), s1..s3 = nonce
  let s0 = 0;
  const s1 = n0;
  const s2 = n1;
  const s3 = n2;

  // Derive authKey (16 bytes = 4 LE u32 words = 2 encrypt calls)
  for (let i = 0; i < 4; i += 2) {
    const { s0: o0, s1: o1 } = encryptLE(xk, s0, s1, s2, s3);
    authKey32[i] = o0;
    authKey32[i + 1] = o1;
    s0 = (s0 + 1) >>> 0;
  }

  // Derive encKey (16 or 32 bytes)
  const encWords = keyLength / 4;
  for (let i = 0; i < encWords; i += 2) {
    const { s0: o0, s1: o1 } = encryptLE(xk, s0, s1, s2, s3);
    encKey32[i] = o0;
    if (i + 1 < encWords) encKey32[i + 1] = o1;
    s0 = (s0 + 1) >>> 0;
  }

  return { authKey, encKey: expandKeyLE(encKey) };
}

// Compute tag: POLYVAL(authKey, AAD || data || lengths), XOR with nonce, clear bit 127, encrypt
function computeTag(
  authKey: Uint8Array,
  encKeySchedule: Uint32Array,
  nonce: Uint8Array,
  data: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const poly = new POLYVAL(authKey);
  if (aad && aad.length > 0) {
    poly.update(aad);
  }
  poly.update(data);

  // Length block: AAD length in bits (u64 LE) || data length in bits (u64 LE)
  const lengthBlock = new Uint8Array(16);
  const aadBits = aad ? aad.length * 8 : 0;
  const dataBits = data.length * 8;
  // AAD bits as LE u64
  lengthBlock[0] = aadBits & 0xff;
  lengthBlock[1] = (aadBits >>> 8) & 0xff;
  lengthBlock[2] = (aadBits >>> 16) & 0xff;
  lengthBlock[3] = (aadBits >>> 24) & 0xff;
  // bytes 4-7 = 0 (no BigInt support for >2^32)
  // Data bits as LE u64
  lengthBlock[8] = dataBits & 0xff;
  lengthBlock[9] = (dataBits >>> 8) & 0xff;
  lengthBlock[10] = (dataBits >>> 16) & 0xff;
  lengthBlock[11] = (dataBits >>> 24) & 0xff;
  // bytes 12-15 = 0
  poly.update(lengthBlock);

  const tag = poly.digest();

  // XOR first 12 bytes with nonce
  for (let i = 0; i < 12; i++) {
    tag[i] ^= nonce[i];
  }
  tag[15] &= 0x7f; // Clear bit 127

  // Encrypt tag as block using LE AES
  const t32 = new Uint32Array(tag.buffer);
  const { s0, s1, s2, s3 } = encryptLE(
    encKeySchedule, t32[0], t32[1], t32[2], t32[3],
  );
  t32[0] = s0;
  t32[1] = s1;
  t32[2] = s2;
  t32[3] = s3;

  return tag;
}

// CTR encrypt/decrypt using tag as initial counter (matching noble-ciphers processSiv)
function processSiv(
  encKeySchedule: Uint32Array,
  tag: Uint8Array,
  input: Uint8Array,
): Uint8Array {
  const counter = new Uint8Array(tag);
  counter[15] |= 0x80; // Force highest bit
  return ctr32LE(encKeySchedule, counter, input);
}

// --- Public API ---

export function aesGcmSivEncrypt(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  const xk = expandKeyLE(key);

  // Derive auth key and encryption key
  const { authKey, encKey } = deriveKeys(xk, key.length, nonce);

  // Compute tag
  const tag = computeTag(authKey, encKey, nonce, data, undefined);

  // CTR encrypt plaintext using tag as counter
  const ciphertext = processSiv(encKey, tag, data);

  // Return ciphertext || tag (matching noble: tag appended at end)
  const result = new Uint8Array(ciphertext.length + TAG_LENGTH);
  result.set(ciphertext, 0);
  result.set(tag, ciphertext.length);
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

  const xk = expandKeyLE(key);

  // Derive auth key and encryption key
  const { authKey, encKey } = deriveKeys(xk, key.length, nonce);

  // CTR decrypt to get plaintext
  const plaintext = processSiv(encKey, receivedTag, ciphertext);

  // Verify tag
  const computedTag = computeTag(authKey, encKey, nonce, plaintext, undefined);

  if (!constantTimeEqual(computedTag, receivedTag)) {
    throw new Error("AES-GCM-SIV: authentication failed");
  }

  return plaintext;
}
