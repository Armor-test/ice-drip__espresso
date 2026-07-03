import { xchacha20Encrypt, xchacha20Decrypt } from "@kaffee/espresso";

describe("XChaCha20", () => {
  it("should encrypt and decrypt with 24-byte nonce", () => {
    const key = new Uint8Array(32).fill(0x01);
    const nonce = new Uint8Array(24).fill(0x02);
    const plaintext = new TextEncoder().encode("hello xchacha");
    
    const ciphertext = xchacha20Encrypt(plaintext, key, nonce);
    const decrypted = xchacha20Decrypt(ciphertext, key, nonce);
    expect(new TextDecoder().decode(decrypted)).toBe("hello xchacha");
  });

  it("should produce different output than ChaCha20", () => {
    const key = new Uint8Array(32).fill(0x01);
    const plaintext = new Uint8Array(64).fill(0x03);
    
    // XChaCha20 with 24-byte nonce
    const xnonce = new Uint8Array(24).fill(0x02);
    const xct = xchacha20Encrypt(plaintext, key, xnonce);
    
    // ChaCha20 with 12-byte nonce (first 12 bytes)
    const { chacha20Encrypt } = require("@kaffee/espresso");
    const cnonce = xnonce.slice(0, 12);
    const ct = chacha20Encrypt(plaintext, key, cnonce);
    
    expect(xct).not.toEqual(ct);
  });
});
