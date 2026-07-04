import { aesGcmSivEncrypt, aesGcmSivDecrypt } from "@kaffee/espresso";
import { gcmsiv as nobleGcmSiv } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const nonce = new Uint8Array(12);
for (let i = 0; i < 12; i++) nonce[i] = 0x10 + i;

test("aes-gcm-siv noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");
  const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);

  const decrypted = nobleGcmSiv(key, nonce).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm-siv noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const cipher = nobleGcmSiv(key, nonce);
  const ciphertext = cipher.encrypt(plaintext);
  const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);

  expect(decrypted).toEqual(plaintext);
});

test("aes-gcm-siv noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key, nonce);
  const nobleCiphertext = nobleGcmSiv(key, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm-siv long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key, nonce);
  const nobleCiphertext = nobleGcmSiv(key, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-gcm-siv with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-gcm-siv test");

  const espressoCiphertext = aesGcmSivEncrypt(plaintext, key16, nonce);
  const nobleCiphertext = nobleGcmSiv(key16, nonce).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
