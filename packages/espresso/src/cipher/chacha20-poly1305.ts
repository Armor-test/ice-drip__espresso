import { ChaCha20Algo } from "../algo/cipher/chacha20.algo";
import { Poly1305Algo } from "../algo/cipher/poly1305.algo";
import { WordArray } from "../core/word-array";

const TAG_SIZE = 16;

/**
 * Encrypt plaintext using ChaCha20-Poly1305 AEAD.
 *
 * @param data - plaintext bytes
 * @param key - 32-byte key
 * @param iv - 12-byte IV/nonce
 * @param aad - additional authenticated data (optional)
 * @returns ciphertext + 16-byte authentication tag
 */
export function chacha20Poly1305Encrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  const keyWordArray = uint8ArrayToWordArray(key);
  const ivWordArray = uint8ArrayToWordArray(iv);

  // Step 1: Generate Poly1305 one-time key using ChaCha20 with counter=0
  const poly1305Key = derivePoly1305Key(keyWordArray, ivWordArray);

  // Step 2: Encrypt plaintext using ChaCha20 with counter=1
  // RFC 8439 §2.8: payload encryption starts at counter 1 because counter 0 produced the OTK
  const cipher = new ChaCha20Algo(1, keyWordArray, { iv: ivWordArray, counter: 1 } as any);
  const dataWordArray = uint8ArrayToWordArray(data);
  const ciphertext = cipher.finalize(dataWordArray);
  const ciphertextBytes = wordArrayToUint8Array(ciphertext);

  // Step 3: Compute Poly1305 MAC over AAD || ciphertext || length encoding
  const mac = new Poly1305Algo(poly1305Key);

  // Process AAD
  if (aad && aad.length > 0) {
    mac.update(uint8ArrayToWordArray(aad));
  }

  // Process ciphertext
  mac.update(ciphertext);

  // Pad AAD and ciphertext to 16-byte boundaries with zeros
  const aadPadLen = (16 - (aad ? aad.length : 0) % 16) % 16;
  if (aadPadLen > 0) {
    mac.update(new WordArray(new Array(Math.ceil(aadPadLen / 4)).fill(0), aadPadLen));
  }

  const ctPadLen = (16 - (ciphertextBytes.length % 16)) % 16;
  if (ctPadLen > 0) {
    mac.update(new WordArray(new Array(Math.ceil(ctPadLen / 4)).fill(0), ctPadLen));
  }

  // Encode lengths as 8-byte little-endian
  const aadLen = aad ? aad.length : 0;
  const ctLen = ciphertextBytes.length;
  const lengthBlock = new Uint8Array(16);
  writeLE64(lengthBlock, 0, aadLen);
  writeLE64(lengthBlock, 8, ctLen);
  mac.update(uint8ArrayToWordArray(lengthBlock));

  const tag = mac.digest();
  const tagBytes = wordArrayToUint8Array(tag);

  // Step 4: Return ciphertext || tag
  const result = new Uint8Array(ciphertextBytes.length + TAG_SIZE);
  result.set(ciphertextBytes, 0);
  result.set(tagBytes, ciphertextBytes.length);
  return result;
}

/**
 * Decrypt ciphertext using ChaCha20-Poly1305 AEAD.
 * Throws if authentication tag verification fails.
 *
 * @param data - ciphertext + 16-byte authentication tag
 * @param key - 32-byte key
 * @param iv - 12-byte IV/nonce
 * @param aad - additional authenticated data (optional)
 * @returns plaintext bytes
 * @throws Error if authentication fails
 */
export function chacha20Poly1305Decrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (data.length < TAG_SIZE) {
    throw new Error("ChaCha20-Poly1305: input too short");
  }

  const ciphertextBytes = data.slice(0, data.length - TAG_SIZE);
  const tagBytes = data.slice(data.length - TAG_SIZE);

  const keyWordArray = uint8ArrayToWordArray(key);
  const ivWordArray = uint8ArrayToWordArray(iv);

  // Step 1: Generate Poly1305 one-time key using ChaCha20 with counter=0
  const poly1305Key = derivePoly1305Key(keyWordArray, ivWordArray);

  // Step 2: Verify Poly1305 MAC
  const mac = new Poly1305Algo(poly1305Key);

  // Process AAD
  if (aad && aad.length > 0) {
    mac.update(uint8ArrayToWordArray(aad));
  }

  // Process ciphertext
  mac.update(uint8ArrayToWordArray(ciphertextBytes));

  // Pad AAD and ciphertext to 16-byte boundaries with zeros
  const aadPadLen = (16 - (aad ? aad.length : 0) % 16) % 16;
  if (aadPadLen > 0) {
    mac.update(new WordArray(new Array(Math.ceil(aadPadLen / 4)).fill(0), aadPadLen));
  }

  const ctPadLen = (16 - (ciphertextBytes.length % 16)) % 16;
  if (ctPadLen > 0) {
    mac.update(new WordArray(new Array(Math.ceil(ctPadLen / 4)).fill(0), ctPadLen));
  }

  // Encode lengths as 8-byte little-endian
  const aadLen = aad ? aad.length : 0;
  const ctLen = ciphertextBytes.length;
  const lengthBlock = new Uint8Array(16);
  writeLE64(lengthBlock, 0, aadLen);
  writeLE64(lengthBlock, 8, ctLen);
  mac.update(uint8ArrayToWordArray(lengthBlock));

  const computedTag = mac.digest();
  const computedTagBytes = wordArrayToUint8Array(computedTag);

  // Constant-time comparison
  if (!constantTimeEqual(computedTagBytes, tagBytes)) {
    throw new Error("ChaCha20-Poly1305: authentication failed");
  }

  // Step 3: Decrypt ciphertext using ChaCha20 with counter=1
  // RFC 8439 §2.8: payload decryption starts at counter 1 because counter 0 produced the OTK
  const cipher = new ChaCha20Algo(1, keyWordArray, { iv: ivWordArray, counter: 1 } as any);
  const ciphertextWordArray = uint8ArrayToWordArray(ciphertextBytes);
  const plaintext = cipher.finalize(ciphertextWordArray);
  return wordArrayToUint8Array(plaintext);
}

function derivePoly1305Key(key: WordArray, iv: WordArray): WordArray {
  const cipher = new ChaCha20Algo(1, key, { iv });
  // Process 32 bytes (one block) to get the Poly1305 key
  // RFC 8439 §2.6: poly1305_key_gen returns block[0..31]
  const zeros = new WordArray([0, 0, 0, 0, 0, 0, 0, 0], 32);
  const result = cipher.finalize(zeros);
  // Return only the first 32 bytes for Poly1305
  return new WordArray(result.words.slice(0, 8), 32);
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

function writeLE64(buf: Uint8Array, offset: number, value: number): void {
  const lo = value & 0xffffffff;
  const hi = Math.floor(value / 0x100000000) & 0xffffffff;
  buf[offset] = lo & 0xff;
  buf[offset + 1] = (lo >>> 8) & 0xff;
  buf[offset + 2] = (lo >>> 16) & 0xff;
  buf[offset + 3] = (lo >>> 24) & 0xff;
  buf[offset + 4] = hi & 0xff;
  buf[offset + 5] = (hi >>> 8) & 0xff;
  buf[offset + 6] = (hi >>> 16) & 0xff;
  buf[offset + 7] = (hi >>> 24) & 0xff;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
