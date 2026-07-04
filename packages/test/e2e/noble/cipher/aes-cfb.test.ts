import { encrypt, decrypt } from "@kaffee/espresso";
import { cfb as nobleCfb } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = Number.parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

function aesCfbEncrypt(data: Uint8Array, key: Uint8Array, ivBytes: Uint8Array): Uint8Array {
  return encrypt("aes", data, key, {
    mode: "cfb",
    padding: "no-padding",
    iv: ivBytes,
  }) as Uint8Array;
}

function aesCfbDecrypt(data: Uint8Array, key: Uint8Array, ivBytes: Uint8Array): Uint8Array {
  const hex = decrypt("aes", data, key, {
    mode: "cfb",
    padding: "no-padding",
    iv: ivBytes,
    outputEncoding: "hex",
  }) as string;
  return hexToBytes(hex);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(16);
for (let i = 0; i < 16; i++) iv[i] = 0x40 + i;

test("aes-cfb noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");

  const ciphertext = aesCfbEncrypt(plaintext, key, iv);

  const decrypted = nobleCfb(key, iv).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-cfb noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCfb(key, iv).encrypt(plaintext);
  const decrypted = aesCfbDecrypt(ciphertext, key, iv);

  expect(decrypted).toEqual(plaintext);
});

test("aes-cfb noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesCfbEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleCfb(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cfb long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesCfbEncrypt(plaintext, key, iv);
  const nobleCiphertext = nobleCfb(key, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-cfb with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-cfb test");

  const espressoCiphertext = aesCfbEncrypt(plaintext, key16, iv);
  const nobleCiphertext = nobleCfb(key16, iv).encrypt(plaintext);

  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
