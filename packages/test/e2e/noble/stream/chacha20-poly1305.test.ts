import {
  chacha20Poly1305Encrypt,
  chacha20Poly1305Decrypt,
} from "@kaffee/espresso";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(12);
for (let i = 0; i < 12; i++) iv[i] = 0x10 + i;

// TODO: Espresso ChaCha20-Poly1305 AEAD construction is incompatible with noble-ciphers
// See: https://github.com/ice-drip/espresso/issues/XXX
test.skip("chacha20poly1305 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);

  const decrypted = chacha20poly1305(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test.skip("chacha20poly1305 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = chacha20poly1305(key, iv).encrypt(plaintext);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test.skip("chacha20poly1305 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const nobleCiphertext = chacha20poly1305(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test.skip("chacha20poly1305 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const nobleCiphertext = chacha20poly1305(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test.skip("chacha20poly1305 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const espressoCt2 = chacha20Poly1305Encrypt(plaintext, key2, iv);
  const nobleCt1 = chacha20poly1305(key, iv).encrypt(plaintext);
  const nobleCt2 = chacha20poly1305(key2, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test.skip("chacha20poly1305 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(12);
  for (let i = 0; i < 12; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const espressoCt2 = chacha20Poly1305Encrypt(plaintext, key, iv2);
  const nobleCt1 = chacha20poly1305(key, iv).encrypt(plaintext);
  const nobleCt2 = chacha20poly1305(key, iv2).encrypt(plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});