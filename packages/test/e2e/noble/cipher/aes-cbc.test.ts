import { encrypt, decrypt } from "@kaffee/espresso";
import { cbc as nobleCbc } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(16);
for (let i = 0; i < 16; i++) iv[i] = 0x20 + i;

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = Number.parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

function aesCbcEncrypt(data: Uint8Array, k: Uint8Array, ivBytes: Uint8Array): Uint8Array {
  return encrypt("aes", data, k, { mode: "cbc", padding: "pkcs7", iv: ivBytes }) as Uint8Array;
}

function aesCbcDecrypt(data: Uint8Array, k: Uint8Array, ivBytes: Uint8Array): Uint8Array {
  const hex = decrypt("aes", data, k, { mode: "cbc", padding: "pkcs7", iv: ivBytes, outputEncoding: "hex" }) as string;
  return hexToBytes(hex);
}

test("aes-cbc noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");

  const ciphertext = aesCbcEncrypt(plaintext, key, iv);

  const decrypted = nobleCbc(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-cbc noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCbc(key, iv).encrypt(plaintext);
  const decrypted = aesCbcDecrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("aes-cbc noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesCbcEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleCbc(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cbc long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesCbcEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleCbc(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cbc with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-cbc test");

  const espressoCiphertext = aesCbcEncrypt(plaintext, key16, iv);
  const nobleCiphertext = nobleCbc(key16, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
