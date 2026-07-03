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
