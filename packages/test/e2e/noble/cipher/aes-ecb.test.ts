import { encrypt, decrypt } from "@kaffee/espresso";
import { ecb as nobleEcb } from "@noble/ciphers/aes.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const ecbOpts = { mode: "ecb" as const, padding: "no-padding" as const };

function aesEcbEncrypt(data: Uint8Array, k: Uint8Array): Uint8Array {
  return encrypt("aes", data, k, ecbOpts) as Uint8Array;
}

function aesEcbDecryptHex(data: Uint8Array, k: Uint8Array): string {
  return decrypt("aes", data, k, ecbOpts) as string;
}

// Both libraries use raw block ECB (no PKCS7 padding) for fair comparison
function nobleEncrypt(data: Uint8Array, k: Uint8Array): Uint8Array {
  return nobleEcb(k, { disablePadding: true }).encrypt(data);
}

function nobleDecrypt(data: Uint8Array, k: Uint8Array): Uint8Array {
  return nobleEcb(k, { disablePadding: true }).decrypt(data);
}

test("aes-ecb noble decrypt espresso encrypt", () => {
  const plaintext = new Uint8Array(32);
  new TextEncoder().encodeInto("Cross-library: espresso -> noble", plaintext);

  const ciphertext = aesEcbEncrypt(plaintext, key);
  const decrypted = nobleDecrypt(ciphertext, key);
  expect(decrypted).toEqual(plaintext);
});

test("aes-ecb noble encrypt espresso decrypt", () => {
  const plaintext = new Uint8Array(32);
  new TextEncoder().encodeInto("Cross-library: noble -> espresso", plaintext);

  const ciphertext = nobleEncrypt(plaintext, key);
  const decryptedHex = aesEcbDecryptHex(ciphertext, key);
  expect(decryptedHex).toBe(bytesToHex(plaintext));
});

test("aes-ecb noble and espresso produce same ciphertext", () => {
  const plaintext = new Uint8Array(32);
  new TextEncoder().encodeInto("Identical output verification", plaintext);

  const espressoCiphertext = aesEcbEncrypt(plaintext, key);
  const nobleCiphertext = nobleEncrypt(plaintext, key);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ecb long input noble and espresso match", () => {
  // 512 bytes (multiple of 16) for no-padding mode
  const plaintext = new Uint8Array(512);
  for (let i = 0; i < 512; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesEcbEncrypt(plaintext, key);
  const nobleCiphertext = nobleEncrypt(plaintext, key);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ecb with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new Uint8Array(32);
  new TextEncoder().encodeInto("aes-128-ecb test", plaintext);

  const espressoCiphertext = aesEcbEncrypt(plaintext, key16);
  const nobleCiphertext = nobleEncrypt(plaintext, key16);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
