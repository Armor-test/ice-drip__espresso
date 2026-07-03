import { aesGcmEncrypt, aesGcmDecrypt } from "@kaffee/espresso";

describe("AES-GCM", () => {
  it("should encrypt and decrypt correctly", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("hello world");

    const ciphertext = aesGcmEncrypt(plaintext, key, iv);
    expect(ciphertext.length).toBe(plaintext.length + 16);

    const decrypted = aesGcmDecrypt(ciphertext, key, iv);
    expect(new TextDecoder().decode(decrypted)).toBe("hello world");
  });

  it("should throw on invalid tag", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("hello");

    const ciphertext = aesGcmEncrypt(plaintext, key, iv);
    ciphertext[ciphertext.length - 1] ^= 0xff;

    expect(() => aesGcmDecrypt(ciphertext, key, iv)).toThrow();
  });

  it("should encrypt and decrypt with AAD", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("secret message");
    const aad = new TextEncoder().encode("header data");

    const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
    const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
    expect(new TextDecoder().decode(decrypted)).toBe("secret message");
  });

  it("should throw when AAD differs on decrypt", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("secret");
    const aad = new TextEncoder().encode("header");

    const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
    const wrongAad = new TextEncoder().encode("tampered");

    expect(() => aesGcmDecrypt(ciphertext, key, iv, wrongAad)).toThrow();
  });

  it("should handle empty plaintext", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);

    const ciphertext = aesGcmEncrypt(new Uint8Array(0), key, iv);
    expect(ciphertext.length).toBe(16);

    const decrypted = aesGcmDecrypt(ciphertext, key, iv);
    expect(decrypted.length).toBe(0);
  });

  it("should work with AES-128 key", () => {
    const key = new Uint8Array(16).fill(0xab);
    const iv = new Uint8Array(12).fill(0xcd);
    const plaintext = new TextEncoder().encode("aes-128-gcm test");

    const ciphertext = aesGcmEncrypt(plaintext, key, iv);
    const decrypted = aesGcmDecrypt(ciphertext, key, iv);
    expect(new TextDecoder().decode(decrypted)).toBe("aes-128-gcm test");
  });
});
