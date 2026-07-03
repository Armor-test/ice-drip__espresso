import { ChaCha20Algo } from "../algo/cipher/chacha20.algo";
import { WordArray } from "../core/word-array";

export function chacha20Encrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  const keyWordArray = uint8ArrayToWordArray(key);
  const ivWordArray = uint8ArrayToWordArray(iv);
  const cipher = new ChaCha20Algo(1, keyWordArray, { iv: ivWordArray });
  const dataWordArray = uint8ArrayToWordArray(data);
  const result = cipher.finalize(dataWordArray);
  return wordArrayToUint8Array(result);
}

export function chacha20Decrypt(data: Uint8Array, key: Uint8Array, iv: Uint8Array): Uint8Array {
  return chacha20Encrypt(data, key, iv);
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
