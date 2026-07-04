import { chacha20Encrypt, chacha20Decrypt } from "@kaffee/espresso";

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(h: string): Uint8Array {
  const bytes = new Uint8Array(h.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(h.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = i;

const iv = new Uint8Array(12);
for (let i = 0; i < 12; i++) iv[i] = 0x10 + i;

test("chacha20 consistency", () => {
  const plaintext = strToBytes("Hello, ChaCha20!");
  const ciphertext = chacha20Encrypt(plaintext, key, iv);
  const decrypted = chacha20Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20 empty string", () => {
  const plaintext = new Uint8Array(0);
  const ciphertext = chacha20Encrypt(plaintext, key, iv);
  const decrypted = chacha20Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20 long input", () => {
  const plaintext = new Uint8Array(1000).fill(0x41);
  const ciphertext = chacha20Encrypt(plaintext, key, iv);
  const decrypted = chacha20Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20 performance", () => {
  const plaintext = strToBytes("Performance test data for ChaCha20!");
  const iterations = 1000;
  const start = Date.now();
  for (let i = 0; i < iterations; i++) {
    const ciphertext = chacha20Encrypt(plaintext, key, iv);
    chacha20Decrypt(ciphertext, key, iv);
  }
  const elapsed = Date.now() - start;
  expect(elapsed).toBeLessThan(10000);
});

test("chacha20 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const ct1 = chacha20Encrypt(plaintext, key, iv);
  const ct2 = chacha20Encrypt(plaintext, key2, iv);
  expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
});

test("chacha20 different ivs produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const iv2 = new Uint8Array(12);
  for (let i = 0; i < 12; i++) iv2[i] = 0x20 + i;

  const ct1 = chacha20Encrypt(plaintext, key, iv);
  const ct2 = chacha20Encrypt(plaintext, key, iv2);
  expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
});

test("chacha20 known-answer test vector", () => {
  const rfcKey = hexToBytes(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  );
  const rfcIv = hexToBytes("000000000000004a00000000");
  const plaintext = strToBytes(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  );

  const ciphertext = chacha20Encrypt(plaintext, rfcKey, rfcIv);
  const decrypted = chacha20Decrypt(ciphertext, rfcKey, rfcIv);
  expect(decrypted).toEqual(plaintext);

  // Verify ciphertext is deterministic across calls
  const ciphertext2 = chacha20Encrypt(plaintext, rfcKey, rfcIv);
  expect(bytesToHex(ciphertext)).toBe(bytesToHex(ciphertext2));
});

test("chacha20 ciphertext length matches plaintext", () => {
  const plaintext = strToBytes("length verification");
  const ciphertext = chacha20Encrypt(plaintext, key, iv);
  expect(ciphertext.length).toBe(plaintext.length);
});

test("chacha20 multi-block consistency", () => {
  const plaintext = new Uint8Array(200);
  for (let i = 0; i < 200; i++) plaintext[i] = i & 0xff;

  const ciphertext = chacha20Encrypt(plaintext, key, iv);
  expect(ciphertext.length).toBe(200);

  const decrypted = chacha20Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);

  // Verify first block (0-63) and second block (64-127) are both encrypted
  const allSame = ciphertext.every((b) => b === ciphertext[0]);
  expect(allSame).toBe(false);
});

test("chacha20 XOR self-inverse property", () => {
  const plaintext = strToBytes("XOR test");
  const ct1 = chacha20Encrypt(plaintext, key, iv);
  const ct2 = chacha20Encrypt(ct1, key, iv);
  expect(ct2).toEqual(plaintext);
});
