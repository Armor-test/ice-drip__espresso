import { encrypt, decrypt } from "@kaffee/espresso";
import { ctr as nobleCtr } from "@noble/ciphers/aes.js";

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

function aesCtrEncrypt(data: Uint8Array, key: Uint8Array, counter: Uint8Array): Uint8Array {
  return encrypt("aes", data, key, {
    mode: "ctr",
    padding: "no-padding",
    iv: counter,
  }) as Uint8Array;
}

function aesCtrDecrypt(data: Uint8Array, key: Uint8Array, counter: Uint8Array): Uint8Array {
  const hex = decrypt("aes", data, key, {
    mode: "ctr",
    padding: "no-padding",
    iv: counter,
    outputEncoding: "hex",
  }) as string;
  return hexToBytes(hex);
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const counter = new Uint8Array(16);
for (let i = 0; i < 16; i++) counter[i] = 0x30 + i;

test("aes-ctr noble decrypt espresso encrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: espresso -> noble");

  const ciphertext = aesCtrEncrypt(plaintext, key, counter);
  const decrypted = nobleCtr(key, counter).decrypt(ciphertext);
  expect(decrypted).toEqual(plaintext);
});

test("aes-ctr noble encrypt espresso decrypt", () => {
  const plaintext = new TextEncoder().encode("Cross-library: noble -> espresso");

  const ciphertext = nobleCtr(key, counter).encrypt(plaintext);
  const decrypted = aesCtrDecrypt(ciphertext, key, counter);
  expect(decrypted).toEqual(plaintext);
});

test("aes-ctr noble and espresso produce same ciphertext", () => {
  const plaintext = new TextEncoder().encode("Identical output verification");

  const espressoCiphertext = aesCtrEncrypt(plaintext, key, counter);
  const nobleCiphertext = nobleCtr(key, counter).encrypt(plaintext);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ctr long input noble and espresso match", () => {
  const plaintext = new Uint8Array(500);
  for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;

  const espressoCiphertext = aesCtrEncrypt(plaintext, key, counter);
  const nobleCiphertext = nobleCtr(key, counter).encrypt(plaintext);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});

test("aes-ctr with 16-byte key cross-library", () => {
  const key16 = new Uint8Array(16).fill(0xab);
  const plaintext = new TextEncoder().encode("aes-128-ctr test");

  const espressoCiphertext = aesCtrEncrypt(plaintext, key16, counter);
  const nobleCiphertext = nobleCtr(key16, counter).encrypt(plaintext);
  expect(bytesToHex(espressoCiphertext)).toBe(bytesToHex(nobleCiphertext));
});
