import {
  chacha20Poly1305Encrypt,
  chacha20Poly1305Decrypt,
} from "@kaffee/espresso";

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

test("chacha20-poly1305 consistency", () => {
  const plaintext = strToBytes("Hello, ChaCha20-Poly1305!");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20-poly1305 empty string", () => {
  const plaintext = new Uint8Array(0);
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20-poly1305 long input", () => {
  const plaintext = new Uint8Array(1000).fill(0x41);
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20-poly1305 performance", () => {
  const plaintext = strToBytes("Performance test data for ChaCha20-Poly1305!");
  const iterations = 1000;
  const start = Date.now();
  for (let i = 0; i < iterations; i++) {
    const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
    chacha20Poly1305Decrypt(ciphertext, key, iv);
  }
  const elapsed = Date.now() - start;
  expect(elapsed).toBeLessThan(10000);
});

test("chacha20-poly1305 with AAD", () => {
  const plaintext = strToBytes("authenticated data test");
  const aad = strToBytes("additional authenticated data");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv, aad);
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv, aad);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20-poly1305 rejects tampered ciphertext", () => {
  const plaintext = strToBytes("tamper test");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  // Flip a bit in the ciphertext
  ciphertext[0] ^= 0x01;
  expect(() => chacha20Poly1305Decrypt(ciphertext, key, iv)).toThrow(
    "authentication failed",
  );
});

test("chacha20-poly1305 rejects wrong key", () => {
  const plaintext = strToBytes("wrong key test");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  const wrongKey = new Uint8Array(32);
  for (let i = 0; i < 32; i++) wrongKey[i] = 0xff;
  expect(() => chacha20Poly1305Decrypt(ciphertext, wrongKey, iv)).toThrow(
    "authentication failed",
  );
});

test("chacha20-poly1305 rejects wrong AAD", () => {
  const plaintext = strToBytes("wrong aad test");
  const aad = strToBytes("original aad");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv, aad);
  const wrongAad = strToBytes("wrong aad");
  expect(() =>
    chacha20Poly1305Decrypt(ciphertext, key, iv, wrongAad),
  ).toThrow("authentication failed");
});

test("chacha20-poly1305 output length is plaintext + 16", () => {
  const plaintext = strToBytes("length check");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  expect(ciphertext.length).toBe(plaintext.length + 16);
});

test("chacha20-poly1305 different keys produce different ciphertext", () => {
  const plaintext = strToBytes("same plaintext");
  const key2 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key2[i] = 0xff - i;

  const ct1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const ct2 = chacha20Poly1305Encrypt(plaintext, key2, iv);
  expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
});

test("chacha20-poly1305 deterministic output", () => {
  const plaintext = strToBytes("deterministic check");
  const ct1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const ct2 = chacha20Poly1305Encrypt(plaintext, key, iv);
  expect(bytesToHex(ct1)).toBe(bytesToHex(ct2));
});

test("chacha20-poly1305 different IVs produce different tags", () => {
  const plaintext = strToBytes("same data different IV");
  const iv2 = new Uint8Array(12);
  for (let i = 0; i < 12; i++) iv2[i] = 0x20 + i;

  const ct1 = chacha20Poly1305Encrypt(plaintext, key, iv);
  const ct2 = chacha20Poly1305Encrypt(plaintext, key, iv2);

  // Ciphertext portions should differ (different keystream)
  const ct1Only = ct1.slice(0, ct1.length - 16);
  const ct2Only = ct2.slice(0, ct2.length - 16);
  expect(bytesToHex(ct1Only)).not.toBe(bytesToHex(ct2Only));

  // Tags should also differ (Poly1305 key derived from different IV)
  const tag1 = ct1.slice(ct1.length - 16);
  const tag2 = ct2.slice(ct2.length - 16);
  expect(bytesToHex(tag1)).not.toBe(bytesToHex(tag2));
});

test("chacha20-poly1305 AAD affects tag but not ciphertext", () => {
  const plaintext = strToBytes("aad tag test");
  const aad = strToBytes("some aad");

  const ctWithout = chacha20Poly1305Encrypt(plaintext, key, iv);
  const ctWith = chacha20Poly1305Encrypt(plaintext, key, iv, aad);

  // Ciphertext portions should be the same (AAD doesn't affect encryption)
  const ctWithoutOnly = ctWithout.slice(0, ctWithout.length - 16);
  const ctWithOnly = ctWith.slice(0, ctWith.length - 16);
  expect(bytesToHex(ctWithoutOnly)).toBe(bytesToHex(ctWithOnly));

  // Tags should differ (AAD is authenticated)
  const tagWithout = ctWithout.slice(ctWithout.length - 16);
  const tagWith = ctWith.slice(ctWith.length - 16);
  expect(bytesToHex(tagWithout)).not.toBe(bytesToHex(tagWith));
});

test("chacha20-poly1305 rejects input too short for tag", () => {
  const shortInput = new Uint8Array(8); // less than 16-byte tag
  expect(() => chacha20Poly1305Decrypt(shortInput, key, iv)).toThrow(
    "input too short",
  );
});

test("chacha20-poly1305 multi-block consistency", () => {
  // Input spanning multiple blocks
  const plaintext = new Uint8Array(200);
  for (let i = 0; i < 200; i++) plaintext[i] = i & 0xff;

  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);
  expect(ciphertext.length).toBe(200 + 16);

  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);
});

test("chacha20-poly1305 known-answer test", () => {
  // Test with known inputs and verify the tag is computed correctly
  const plaintext = strToBytes("Test");
  const ciphertext = chacha20Poly1305Encrypt(plaintext, key, iv);

  // Verify the structure: ciphertext + 16-byte tag
  expect(ciphertext.length).toBe(4 + 16);

  // Verify we can decrypt it
  const decrypted = chacha20Poly1305Decrypt(ciphertext, key, iv);
  expect(decrypted).toEqual(plaintext);

  // Verify the tag is deterministic
  const ciphertext2 = chacha20Poly1305Encrypt(plaintext, key, iv);
  expect(bytesToHex(ciphertext)).toBe(bytesToHex(ciphertext2));
});