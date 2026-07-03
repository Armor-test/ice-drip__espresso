import { aesGcmSivEncrypt, aesGcmSivDecrypt } from "@kaffee/espresso";

describe("AES-GCM-SIV", () => {
  it("should encrypt and decrypt correctly", () => {
    const key = new Uint8Array(32).fill(0x01);
    const nonce = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("hello world");

    const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
    expect(ciphertext.length).toBe(plaintext.length + 16);

    const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
    expect(new TextDecoder().decode(decrypted)).toBe("hello world");
  });

  it("should be nonce-misuse resistant", () => {
    const key = new Uint8Array(32).fill(0x01);
    const nonce = new Uint8Array(12).fill(0x02);
    const pt1 = new TextEncoder().encode("aaa");
    const pt2 = new TextEncoder().encode("bbb");

    const ct1 = aesGcmSivEncrypt(pt1, key, nonce);
    const ct2 = aesGcmSivEncrypt(pt2, key, nonce);

    // Different plaintexts should produce different ciphertexts
    expect(ct1).not.toEqual(ct2);

    // But same plaintext + nonce should produce same ciphertext
    const ct3 = aesGcmSivEncrypt(pt1, key, nonce);
    expect(ct1).toEqual(ct3);
  });

  it("should throw on authentication failure", () => {
    const key = new Uint8Array(32).fill(0x01);
    const nonce = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("test");

    const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
    ciphertext[ciphertext.length - 1] ^= 0xff;

    expect(() => aesGcmSivDecrypt(ciphertext, key, nonce)).toThrow();
  });

  it("should handle empty plaintext", () => {
    const key = new Uint8Array(32).fill(0x01);
    const nonce = new Uint8Array(12).fill(0x02);

    const ciphertext = aesGcmSivEncrypt(new Uint8Array(0), key, nonce);
    expect(ciphertext.length).toBe(16);

    const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
    expect(decrypted.length).toBe(0);
  });

  it("should work with AES-128 key", () => {
    const key = new Uint8Array(16).fill(0xab);
    const nonce = new Uint8Array(12).fill(0xcd);
    const plaintext = new TextEncoder().encode("aes-128-gcm-siv test");

    const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
    const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
    expect(new TextDecoder().decode(decrypted)).toBe("aes-128-gcm-siv test");
  });
});
