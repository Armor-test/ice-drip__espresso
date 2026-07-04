import { aesGcmEncrypt, aesGcmDecrypt } from "@kaffee/espresso";
import { gcm as nobleGcm } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(12);
for (let i = 0; i < 12; i++) iv[i] = 0x10 + i;

test("aes-gcm noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  const ciphertext = aesGcmEncrypt(plaintext, key, iv);

  const decrypted = nobleGcm(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const cipher = nobleGcm(key, iv);
  const ciphertext = cipher.encrypt(plaintext);
  const decrypted = aesGcmDecrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesGcmEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleGcm(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm with AAD cross-library", () => {
  const plaintext = new TextEncoder().encode("secret message");
  const aad = new TextEncoder().encode("header data");

  const espressoCiphertext = aesGcmEncrypt(plaintext, key, iv, aad);
  const nobleCiphertext = nobleGcm(key, iv, aad).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesGcmEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleGcm(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-gcm test");

  const espressoCiphertext = aesGcmEncrypt(plaintext, key16, iv);
  const nobleCiphertext = nobleGcm(key16, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
