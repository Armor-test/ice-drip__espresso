import { aesGcmEncrypt, aesGcmDecrypt } from "@kaffee/espresso";
import { gcm as nobleGcm } from "@noble/ciphers/aes.js";

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("AES-GCM", () => {
  // ──────────────────────────────────────────────
  // RFC 5288 Test Vectors (Known-Answer Tests)
  // ──────────────────────────────────────────────

  describe("RFC 5288 Test Vectors", () => {
    it("AES-128-GCM (RFC 5288 §3)", () => {
      const key = hexToBytes("feffe9928665731c6d6a8f9467308308");
      const iv = hexToBytes("cafebabefacedbaddecaf888");
      const plaintext = hexToBytes(
        "d9313225f88406e5a55909c5aff5269a" +
          "86a7a9531534f7da2e4c303d8a318a72" +
          "1c3c0c95956809532fcf0e2449a6b525" +
          "b16aedf5aa0de657ba637b391aafd255"
      );
      const expectedCiphertext = hexToBytes(
        "42831ec2217774244b7221b784d0d49c" +
          "e3aa212f2c02a4e035c17e2329aca12e" +
          "21d514b25466931c7d8f6a5aac84aa05" +
          "1ba30b396a0aac973d58e091473f5985"
      );
      const expectedTag = hexToBytes("4d5c2af327cd64a62cf35abd2ba6fab4");

      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      // ciphertext = encrypted data + 16-byte tag
      expect(ciphertext.length).toBe(plaintext.length + 16);
      expect(bytesToHex(ciphertext.slice(0, plaintext.length))).toBe(
        bytesToHex(expectedCiphertext)
      );
      expect(bytesToHex(ciphertext.slice(plaintext.length))).toBe(
        bytesToHex(expectedTag)
      );
    });

    it("AES-256-GCM with empty plaintext (RFC 5288 §3)", () => {
      const key = hexToBytes(
        "00000000000000000000000000000000" + "00000000000000000000000000000000"
      );
      const iv = hexToBytes("000000000000000000000000");
      const expectedTag = hexToBytes("530f8afbc74536b9a963b4f1c4cb738b");

      const ciphertext = aesGcmEncrypt(new Uint8Array(0), key, iv);
      expect(ciphertext.length).toBe(16);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expectedTag));
    });
  });

  // ──────────────────────────────────────────────
  // Different Key Sizes
  // ──────────────────────────────────────────────

  describe("Different Key Sizes", () => {
    const plaintext = new Uint8Array([
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
      0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
      0x0d, 0x0e, 0x0f, 0x10,
    ]);
    const iv = new Uint8Array(12).fill(0x42);

    it("AES-128 (16-byte key)", () => {
      const key = new Uint8Array(16).fill(0xab);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("AES-192 (24-byte key)", () => {
      const key = new Uint8Array(24).fill(0xcd);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("AES-256 (32-byte key)", () => {
      const key = new Uint8Array(32).fill(0xef);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });
  });

  // ──────────────────────────────────────────────
  // Edge Cases
  // ──────────────────────────────────────────────

  describe("Edge Cases", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);

    it("empty plaintext", () => {
      const ciphertext = aesGcmEncrypt(new Uint8Array(0), key, iv);
      expect(ciphertext.length).toBe(16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted.length).toBe(0);
    });

    it("single byte plaintext", () => {
      const plaintext = new Uint8Array([0x42]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(1 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("plaintext exactly 16 bytes (one block)", () => {
      const plaintext = new Uint8Array(16).fill(0xff);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(16 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("plaintext exactly 32 bytes (two blocks)", () => {
      const plaintext = new Uint8Array(32);
      for (let i = 0; i < 32; i++) plaintext[i] = i;
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(32 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("plaintext 7 bytes (partial block, not aligned)", () => {
      const plaintext = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(7 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("plaintext 15 bytes (one block minus one)", () => {
      const plaintext = new Uint8Array(15).fill(0xab);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(15 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("plaintext 17 bytes (one block plus one)", () => {
      const plaintext = new Uint8Array(17);
      for (let i = 0; i < 17; i++) plaintext[i] = i;
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(17 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("long plaintext (1024 bytes)", () => {
      const plaintext = new Uint8Array(1024);
      for (let i = 0; i < 1024; i++) plaintext[i] = i & 0xff;
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(1024 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("long plaintext (4097 bytes, crosses multiple blocks)", () => {
      const plaintext = new Uint8Array(4097);
      for (let i = 0; i < 4097; i++) plaintext[i] = (i * 7) & 0xff;
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      expect(ciphertext.length).toBe(4097 + 16);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });
  });

  // ──────────────────────────────────────────────
  // Error Handling
  // ──────────────────────────────────────────────

  describe("Error Handling", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

    it("wrong key → decryption should fail", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const wrongKey = new Uint8Array(32).fill(0xff);
      expect(() => aesGcmDecrypt(ciphertext, wrongKey, iv)).toThrow();
    });

    it("wrong IV → decryption should fail", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const wrongIv = new Uint8Array(12).fill(0xff);
      expect(() => aesGcmDecrypt(ciphertext, key, wrongIv)).toThrow();
    });

    it("corrupted tag → decryption should fail", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const corrupted = new Uint8Array(ciphertext);
      corrupted[corrupted.length - 1] ^= 0xff;
      expect(() => aesGcmDecrypt(corrupted, key, iv)).toThrow();
    });

    it("corrupted ciphertext → decryption should fail", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const corrupted = new Uint8Array(ciphertext);
      corrupted[0] ^= 0xff;
      expect(() => aesGcmDecrypt(corrupted, key, iv)).toThrow();
    });

    it("input too short (< 16 bytes)", () => {
      const shortInput = new Uint8Array(15).fill(0x01);
      expect(() => aesGcmDecrypt(shortInput, key, iv)).toThrow();
    });

    it("input exactly 16 bytes (only tag, no ciphertext) → should fail", () => {
      const tagOnly = new Uint8Array(16).fill(0x01);
      expect(() => aesGcmDecrypt(tagOnly, key, iv)).toThrow();
    });
  });

  // ──────────────────────────────────────────────
  // AAD Variations
  // ──────────────────────────────────────────────

  describe("AAD Variations", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

    it("without AAD", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("with AAD", () => {
      const aad = new Uint8Array([0xaa, 0xbb, 0xcc]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("AAD 1 byte", () => {
      const aad = new Uint8Array([0xff]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("AAD 15 bytes (one block minus one)", () => {
      const aad = new Uint8Array(15).fill(0xab);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("AAD exactly 16 bytes (one block)", () => {
      const aad = new Uint8Array(16).fill(0xcd);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("AAD 17 bytes (one block plus one)", () => {
      const aad = new Uint8Array(17).fill(0xef);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("AAD 100 bytes", () => {
      const aad = new Uint8Array(100);
      for (let i = 0; i < 100; i++) aad[i] = i & 0xff;
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv, aad);
      expect(decrypted).toEqual(plaintext);
    });

    it("wrong AAD on decryption → should fail", () => {
      const aad = new Uint8Array([0xaa, 0xbb, 0xcc]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      const wrongAad = new Uint8Array([0xaa, 0xbb, 0xdd]);
      expect(() => aesGcmDecrypt(ciphertext, key, iv, wrongAad)).toThrow();
    });

    it("AAD present on encrypt, absent on decrypt → should fail", () => {
      const aad = new Uint8Array([0xaa, 0xbb]);
      const ciphertext = aesGcmEncrypt(plaintext, key, iv, aad);
      expect(() => aesGcmDecrypt(ciphertext, key, iv)).toThrow();
    });

    it("AAD absent on encrypt, present on decrypt → should fail", () => {
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const aad = new Uint8Array([0xaa, 0xbb]);
      expect(() => aesGcmDecrypt(ciphertext, key, iv, aad)).toThrow();
    });
  });

  // ──────────────────────────────────────────────
  // Determinism
  // ──────────────────────────────────────────────

  describe("Determinism", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(12).fill(0x02);
    const plaintext = new TextEncoder().encode("determinism test");

    it("same key + IV + plaintext → same ciphertext", () => {
      const ct1 = aesGcmEncrypt(plaintext, key, iv);
      const ct2 = aesGcmEncrypt(plaintext, key, iv);
      expect(bytesToHex(ct1)).toBe(bytesToHex(ct2));
    });

    it("different IV → different ciphertext", () => {
      const ct1 = aesGcmEncrypt(plaintext, key, iv);
      const iv2 = new Uint8Array(12).fill(0x99);
      const ct2 = aesGcmEncrypt(plaintext, key, iv2);
      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });

    it("different key → different ciphertext", () => {
      const ct1 = aesGcmEncrypt(plaintext, key, iv);
      const key2 = new Uint8Array(32).fill(0xff);
      const ct2 = aesGcmEncrypt(plaintext, key2, iv);
      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });

    it("different plaintext → different ciphertext", () => {
      const ct1 = aesGcmEncrypt(plaintext, key, iv);
      const plaintext2 = new TextEncoder().encode("determinism test v2");
      const ct2 = aesGcmEncrypt(plaintext2, key, iv);
      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });
  });

  // ──────────────────────────────────────────────
  // Cross-Validation with noble-ciphers
  // ──────────────────────────────────────────────

  describe("Cross-Validation with noble-ciphers", () => {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = i;
    const iv = new Uint8Array(12);
    for (let i = 0; i < 12; i++) iv[i] = 0x10 + i;

    it("encrypt with espresso, decrypt with noble", () => {
      const plaintext = new TextEncoder().encode("espresso -> noble cross-validation");
      const ciphertext = aesGcmEncrypt(plaintext, key, iv);
      const decrypted = nobleGcm(key, iv).decrypt(ciphertext);
      expect(decrypted).toEqual(plaintext);
    });

    it("encrypt with noble, decrypt with espresso", () => {
      const plaintext = new TextEncoder().encode("noble -> espresso cross-validation");
      const ciphertext = nobleGcm(key, iv).encrypt(plaintext);
      const decrypted = aesGcmDecrypt(ciphertext, key, iv);
      expect(decrypted).toEqual(plaintext);
    });

    it("byte-identical ciphertext output", () => {
      const plaintext = new TextEncoder().encode("byte-identical verification");
      const espressoCt = aesGcmEncrypt(plaintext, key, iv);
      const nobleCt = nobleGcm(key, iv).encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with AAD", () => {
      const plaintext = new TextEncoder().encode("cross-validation with aad");
      const aad = new TextEncoder().encode("header");
      const espressoCt = aesGcmEncrypt(plaintext, key, iv, aad);
      const nobleCt = nobleGcm(key, iv, aad).encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with AES-128 key", () => {
      const key16 = new Uint8Array(16).fill(0xab);
      const plaintext = new TextEncoder().encode("aes-128 cross-validation");
      const espressoCt = aesGcmEncrypt(plaintext, key16, iv);
      const nobleCt = nobleGcm(key16, iv).encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with AES-192 key", () => {
      const key24 = new Uint8Array(24).fill(0xcd);
      const plaintext = new TextEncoder().encode("aes-192 cross-validation");
      const espressoCt = aesGcmEncrypt(plaintext, key24, iv);
      const nobleCt = nobleGcm(key24, iv).encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation long input (500 bytes)", () => {
      const plaintext = new Uint8Array(500);
      for (let i = 0; i < 500; i++) plaintext[i] = i & 0xff;
      const espressoCt = aesGcmEncrypt(plaintext, key, iv);
      const nobleCt = nobleGcm(key, iv).encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation empty plaintext", () => {
      const espressoCt = aesGcmEncrypt(new Uint8Array(0), key, iv);
      const nobleCt = nobleGcm(key, iv).encrypt(new Uint8Array(0));
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });
  });
});
