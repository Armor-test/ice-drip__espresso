import { ChaCha20Algo } from "../algo/cipher/chacha20.algo";
import { WordArray } from "../core/word-array";

export function xchacha20Encrypt(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  if (nonce.length !== 24) {
    throw new Error("XChaCha20: nonce must be 24 bytes");
  }
  
  // HChaCha20: derive 32-byte subkey from first 16 bytes of nonce
  const hchachaKey = hchacha20(key, nonce.slice(0, 16));
  
  // Use subkey with last 12 bytes of nonce (with 4-byte zero prefix)
  const chachaNonce = new Uint8Array(12);
  chachaNonce.set(nonce.slice(16, 24), 4);
  
  const keyWordArray = uint8ArrayToWordArray(hchachaKey);
  const ivWordArray = uint8ArrayToWordArray(chachaNonce);
  const cipher = new ChaCha20Algo(1, keyWordArray, { iv: ivWordArray });
  const dataWordArray = uint8ArrayToWordArray(data);
  const result = cipher.finalize(dataWordArray);
  return wordArrayToUint8Array(result);
}

export function xchacha20Decrypt(
  data: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  return xchacha20Encrypt(data, key, nonce);
}

function hchacha20(key: Uint8Array, input: Uint8Array): Uint8Array {
  // HChaCha20 core: 20 rounds of ChaCha20 quarter-round
  const state = new Uint32Array(16);
  
  // Constants
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  
  // Key
  for (let i = 0; i < 8; i++) {
    state[4 + i] = readLE32(key, i * 4);
  }
  
  // Input (nonce)
  for (let i = 0; i < 4; i++) {
    state[12 + i] = readLE32(input, i * 4);
  }
  
  // 20 rounds (10 double rounds)
  const working = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }
  
  // Output: state[0..3] || state[12..15] (after adding original state)
  const output = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    writeLE32(output, i * 4, (working[i] + state[i]) | 0);
    writeLE32(output, 16 + i * 4, (working[12 + i] + state[12 + i]) | 0);
  }
  
  return output;
}

function quarterRound(state: Uint32Array, a: number, b: number, c: number, d: number): void {
  state[a] = (state[a] + state[b]) | 0;
  state[d] = rotateLeft(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) | 0;
  state[b] = rotateLeft(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b]) | 0;
  state[d] = rotateLeft(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) | 0;
  state[b] = rotateLeft(state[b] ^ state[c], 7);
}

function rotateLeft(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}

function readLE32(buf: Uint8Array, offset: number): number {
  return (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0;
}

function writeLE32(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >>> 8) & 0xff;
  buf[offset + 2] = (value >>> 16) & 0xff;
  buf[offset + 3] = (value >>> 24) & 0xff;
}

function uint8ArrayToWordArray(u8arr: Uint8Array): WordArray {
  const words: number[] = [];
  for (let i = 0; i < u8arr.length; i += 4) {
    words.push(
      ((u8arr[i] << 24) | (u8arr[i + 1] << 16) | (u8arr[i + 2] << 8) | u8arr[i + 3]) >>> 0,
    );
  }
  return new WordArray(words, u8arr.length);
}

function wordArrayToUint8Array(wordArray: WordArray): Uint8Array {
  const { words, sigBytes } = wordArray;
  const result = new Uint8Array(sigBytes);
  for (let i = 0; i < sigBytes; i++) {
    result[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return result;
}
