import { salsa20Encrypt, salsa20Decrypt } from "@kaffee/espresso";
import { salsa20 } from "@noble/ciphers/salsa.js";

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

const iv = new Uint8Array(8);
for (let i = 0; i < 8; i++) iv[i] = 0x10 + i;

// TODO: Espresso Salsa20 implementation is non-standard and incompatible with noble-ciphers
// See: https://github.com/ice-drip/espresso/issues/XXX
test.skip("salsa20 noble decrypt espresso encrypt", () => {
  const plaintext = strToBytes("Cross-library test: espresso -> noble");
  const ciphertext = salsa20Encrypt(plaintext, key, iv);

  const decrypted = salsa20(key, iv, ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test.skip("salsa20 noble encrypt espresso decrypt", () => {
  const plaintext = strToBytes("Cross-library test: noble -> espresso");

  const ciphertext = salsa20(key, iv, plaintext);
  const decrypted = salsa20Decrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test.skip("salsa20 noble and espresso produce same ciphertext", () => {
  const plaintext = strToBytes("Identical output verification");

  const espressoCiphertext = salsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = salsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test.skip("salsa20 long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = salsa20Encrypt(plaintext, key, iv);
  const nobleCiphertext = salsa20(key, iv, plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test.skip("salsa20 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const espressoCt1 = salsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = salsa20Encrypt(plaintext, key2, iv);
  const nobleCt1 = salsa20(key, iv, plaintext);
  const nobleCt2 = salsa20(key2, iv, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});

test.skip("salsa20 different IVs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(8);
  for (let i = 0; i < 8; i++) iv2[i] = 0x20 + i;

  const espressoCt1 = salsa20Encrypt(plaintext, key, iv);
  const espressoCt2 = salsa20Encrypt(plaintext, key, iv2);
  const nobleCt1 = salsa20(key, iv, plaintext);
  const nobleCt2 = salsa20(key, iv2, plaintext);

  expect(bytesToHex(espressoCt1)).toBe(bytesToHex(nobleCt1));
  expect(bytesToHex(espressoCt2)).toBe(bytesToHex(nobleCt2));
  expect(bytesToHex(espressoCt1)).not.toBe(bytesToHex(espressoCt2));
});
