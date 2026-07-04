import { aesGcmSivEncrypt, aesGcmSivDecrypt } from "@kaffee/espresso";
import { gcmsiv as nobleGcmSiv } from "@noble/ciphers/aes.js";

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

describe("AES-GCM-SIV", () => {
  // ──────────────────────────────────────────────
  // RFC 8452 Test Vectors (Appendix C.1)
  // AEAD_AES_128_GCM_SIV
  // ──────────────────────────────────────────────

  describe("RFC 8452 Test Vectors (AES-128-GCM-SIV)", () => {
    const key = hexToBytes("01000000000000000000000000000000");
    const nonce = hexToBytes("030000000000000000000000");

    it("should match RFC vector: 0-byte plaintext", () => {
      const plaintext = new Uint8Array(0);
      const expected = hexToBytes(
        "dc20e2d83f25705bb49e439eca56de25",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 8-byte plaintext", () => {
      const plaintext = hexToBytes("0100000000000000");
      const expected = hexToBytes(
        "b5d839330ac7b786578782fff6013b815b287c22493a364c",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 12-byte plaintext", () => {
      const plaintext = hexToBytes("010000000000000000000000");
      const expected = hexToBytes(
        "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 16-byte plaintext (one block)", () => {
      const plaintext = hexToBytes("01000000000000000000000000000000");
      const expected = hexToBytes(
        "743f7c8077ab25f8624e2e948579cf77303aaf90f6fe21199c6068577437a0c4",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 32-byte plaintext (two blocks)", () => {
      const plaintext = hexToBytes(
        "01000000000000000000000000000000" + "02000000000000000000000000000000",
      );
      const expected = hexToBytes(
        "84e07e62ba83a6585417245d7ec413a9" +
          "fe427d6315c09b57ce45f2e3936a9445" +
          "1a8e45dcd4578c667cd86847bf6155ff",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 48-byte plaintext (three blocks)", () => {
      const plaintext = hexToBytes(
        "01000000000000000000000000000000" +
          "02000000000000000000000000000000" +
          "03000000000000000000000000000000",
      );
      const expected = hexToBytes(
        "3fd24ce1f5a67b75bf2351f181a475c7" +
          "b800a5b4d3dcf70106b1eea82fa1d64d" +
          "f42bf7226122fa92e17a40eeaac1201b" +
          "5e6e311dbf395d35b0fe39c2714388f8",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });

    it("should match RFC vector: 64-byte plaintext (four blocks)", () => {
      const plaintext = hexToBytes(
        "01000000000000000000000000000000" +
          "02000000000000000000000000000000" +
          "03000000000000000000000000000000" +
          "04000000000000000000000000000000",
      );
      const expected = hexToBytes(
        "2433668f1058190f6d43e360f4f35cd8" +
          "e475127cfca7028ea8ab5c20f7ab2af0" +
          "2516a2bdcbc08d521be37ff28c152bba" +
          "36697f25b4cd169c6590d1dd39566d3f" +
          "8a263dd317aa88d56bdf3936dba75bb8",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });
  });

  // ──────────────────────────────────────────────
  // RFC 8452 Test Vectors (AES-256-GCM-SIV)
  // ──────────────────────────────────────────────

  describe("RFC 8452 Test Vectors (AES-256-GCM-SIV)", () => {
    const key = hexToBytes(
      "0200000000000000000000000000000000000000000000000000000000000000",
    );
    const nonce = hexToBytes("030000000000000000000000");

    it("should match RFC vector: 8-byte plaintext", () => {
      const plaintext = hexToBytes("0100000000000000");
      const expected = hexToBytes(
        "f053894ce6b2a396aed6f6333854890002c78cef4a604ed8",
      );
      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(bytesToHex(ciphertext)).toBe(bytesToHex(expected));
    });
  });

  // ──────────────────────────────────────────────
  // Different Key Sizes
  // ──────────────────────────────────────────────

  describe("Different Key Sizes", () => {
    it("should work with AES-128-GCM-SIV (16-byte key)", () => {
      const key = new Uint8Array(16).fill(0xab);
      const nonce = new Uint8Array(12).fill(0xcd);
      const plaintext = new TextEncoder().encode("aes-128 test");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(plaintext.length + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should work with AES-256-GCM-SIV (32-byte key)", () => {
      const key = new Uint8Array(32).fill(0xab);
      const nonce = new Uint8Array(12).fill(0xcd);
      const plaintext = new TextEncoder().encode("aes-256 test");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(plaintext.length + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should produce different ciphertexts for different key sizes with same plaintext", () => {
      const key16 = new Uint8Array(16).fill(0x01);
      const key32 = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array([0x01, 0x02, 0x03, 0x04]);

      const ct128 = aesGcmSivEncrypt(plaintext, key16, nonce);
      const ct256 = aesGcmSivEncrypt(plaintext, key32, nonce);
      expect(bytesToHex(ct128)).not.toBe(bytesToHex(ct256));
    });
  });

  // ──────────────────────────────────────────────
  // Edge Cases
  // ──────────────────────────────────────────────

  describe("Edge Cases", () => {
    it("should handle empty plaintext", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);

      const ciphertext = aesGcmSivEncrypt(new Uint8Array(0), key, nonce);
      expect(ciphertext.length).toBe(16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted.length).toBe(0);
    });

    it("should handle single-byte plaintext", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array([0xff]);

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(1 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should handle plaintext exactly 16 bytes (one block)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array(16).fill(0x42);

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(16 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should handle plaintext not aligned to block size (7 bytes)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array([0, 1, 2, 3, 4, 5, 6]);

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(7 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should handle plaintext not aligned to block size (17 bytes)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array(17).fill(0xaa);

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(17 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should handle long plaintext (1024 bytes)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array(1024);
      for (let i = 0; i < plaintext.length; i++) {
        plaintext[i] = i & 0xff;
      }

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(1024 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("should handle long plaintext (4097 bytes, crosses block boundaries)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new Uint8Array(4097);
      for (let i = 0; i < plaintext.length; i++) {
        plaintext[i] = (i * 7) & 0xff;
      }

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(4097 + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });
  });

  // ──────────────────────────────────────────────
  // Error Handling
  // ──────────────────────────────────────────────

  describe("Error Handling", () => {
    it("should throw on wrong key during decryption", () => {
      const key = new Uint8Array(32).fill(0x01);
      const wrongKey = new Uint8Array(32).fill(0x02);
      const nonce = new Uint8Array(12).fill(0x03);
      const plaintext = new TextEncoder().encode("secret");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(() => aesGcmSivDecrypt(ciphertext, wrongKey, nonce)).toThrow();
    });

    it("should throw on wrong nonce during decryption", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const wrongNonce = new Uint8Array(12).fill(0x03);
      const plaintext = new TextEncoder().encode("secret");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(() => aesGcmSivDecrypt(ciphertext, key, wrongNonce)).toThrow();
    });

    it("should throw on corrupted tag", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new TextEncoder().encode("test");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      ciphertext[ciphertext.length - 1] ^= 0xff;

      expect(() => aesGcmSivDecrypt(ciphertext, key, nonce)).toThrow();
    });

    it("should throw on corrupted ciphertext (body)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new TextEncoder().encode("test data here");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      ciphertext[0] ^= 0xff;

      expect(() => aesGcmSivDecrypt(ciphertext, key, nonce)).toThrow();
    });

    it("should throw on input too short (less than 16 bytes for tag)", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const shortInput = new Uint8Array(8);

      expect(() => aesGcmSivDecrypt(shortInput, key, nonce)).toThrow();
    });

    it("should throw on zero-length input", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);

      expect(() => aesGcmSivDecrypt(new Uint8Array(0), key, nonce)).toThrow();
    });
  });

  // ──────────────────────────────────────────────
  // Nonce-Misuse Resistance Properties
  // ──────────────────────────────────────────────

  describe("Nonce-Misuse Resistance", () => {
    const key = new Uint8Array(32).fill(0x01);

    it("same nonce + different plaintexts → different ciphertexts", () => {
      const nonce = new Uint8Array(12).fill(0x02);
      const pt1 = new TextEncoder().encode("aaa");
      const pt2 = new TextEncoder().encode("bbb");

      const ct1 = aesGcmSivEncrypt(pt1, key, nonce);
      const ct2 = aesGcmSivEncrypt(pt2, key, nonce);

      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });

    it("same nonce + same plaintexts → same ciphertexts (deterministic)", () => {
      const nonce = new Uint8Array(12).fill(0x02);
      const pt = new TextEncoder().encode("hello");

      const ct1 = aesGcmSivEncrypt(pt, key, nonce);
      const ct2 = aesGcmSivEncrypt(pt, key, nonce);

      expect(bytesToHex(ct1)).toBe(bytesToHex(ct2));
    });

    it("repeated nonce only reveals plaintext equality", () => {
      const nonce = new Uint8Array(12).fill(0x02);
      const pt1 = new TextEncoder().encode("same");
      const pt2 = new TextEncoder().encode("same");
      const pt3 = new TextEncoder().encode("different");

      const ct1 = aesGcmSivEncrypt(pt1, key, nonce);
      const ct2 = aesGcmSivEncrypt(pt2, key, nonce);
      const ct3 = aesGcmSivEncrypt(pt3, key, nonce);

      // Same plaintext → same ciphertext
      expect(bytesToHex(ct1)).toBe(bytesToHex(ct2));
      // Different plaintext → different ciphertext
      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct3));
    });

    it("different nonces + same plaintext → different ciphertexts", () => {
      const nonce1 = new Uint8Array(12).fill(0x01);
      const nonce2 = new Uint8Array(12).fill(0x02);
      const pt = new TextEncoder().encode("hello");

      const ct1 = aesGcmSivEncrypt(pt, key, nonce1);
      const ct2 = aesGcmSivEncrypt(pt, key, nonce2);

      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });
  });

  // ──────────────────────────────────────────────
  // Determinism
  // ──────────────────────────────────────────────

  describe("Determinism", () => {
    it("same key + nonce + plaintext → same ciphertext", () => {
      const key = new Uint8Array(32).fill(0x42);
      const nonce = new Uint8Array(12).fill(0x24);
      const plaintext = new TextEncoder().encode("deterministic test");

      const ct1 = aesGcmSivEncrypt(plaintext, key, nonce);
      const ct2 = aesGcmSivEncrypt(plaintext, key, nonce);
      const ct3 = aesGcmSivEncrypt(plaintext, key, nonce);

      expect(bytesToHex(ct1)).toBe(bytesToHex(ct2));
      expect(bytesToHex(ct2)).toBe(bytesToHex(ct3));
    });

    it("different nonce → different ciphertext", () => {
      const key = new Uint8Array(32).fill(0x42);
      const nonce1 = new Uint8Array(12).fill(0x01);
      const nonce2 = new Uint8Array(12).fill(0x02);
      const plaintext = new TextEncoder().encode("same plaintext");

      const ct1 = aesGcmSivEncrypt(plaintext, key, nonce1);
      const ct2 = aesGcmSivEncrypt(plaintext, key, nonce2);

      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });

    it("different key → different ciphertext", () => {
      const key1 = new Uint8Array(32).fill(0x01);
      const key2 = new Uint8Array(32).fill(0x02);
      const nonce = new Uint8Array(12).fill(0x03);
      const plaintext = new TextEncoder().encode("same plaintext");

      const ct1 = aesGcmSivEncrypt(plaintext, key1, nonce);
      const ct2 = aesGcmSivEncrypt(plaintext, key2, nonce);

      expect(bytesToHex(ct1)).not.toBe(bytesToHex(ct2));
    });
  });

  // ──────────────────────────────────────────────
  // Cross-Validation with noble-ciphers
  // ──────────────────────────────────────────────

  describe("Cross-Validation with noble-ciphers", () => {
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = i;

    it("encrypt with espresso, decrypt with noble", () => {
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x10 + i;
      const plaintext = new TextEncoder().encode("espresso -> noble cross-validation");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      const noble = nobleGcmSiv(key, nonce);
      const decrypted = noble.decrypt(ciphertext);
      expect(decrypted).toEqual(plaintext);
    });

    it("encrypt with noble, decrypt with espresso", () => {
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x20 + i;
      const plaintext = new TextEncoder().encode("noble -> espresso cross-validation");

      const noble = nobleGcmSiv(key, nonce);
      const ciphertext = noble.encrypt(plaintext);
      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(decrypted).toEqual(plaintext);
    });

    it("byte-identical ciphertext output", () => {
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x30 + i;
      const plaintext = new TextEncoder().encode("byte-identical verification");

      const espressoCt = aesGcmSivEncrypt(plaintext, key, nonce);
      const noble = nobleGcmSiv(key, nonce);
      const nobleCt = noble.encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with AES-128 key", () => {
      const key16 = new Uint8Array(16).fill(0xab);
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x40 + i;
      const plaintext = new TextEncoder().encode("aes-128 cross-validation");

      const espressoCt = aesGcmSivEncrypt(plaintext, key16, nonce);
      const noble = nobleGcmSiv(key16, nonce);
      const nobleCt = noble.encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with empty plaintext", () => {
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x50 + i;

      const espressoCt = aesGcmSivEncrypt(new Uint8Array(0), key, nonce);
      const noble = nobleGcmSiv(key, nonce);
      const nobleCt = noble.encrypt(new Uint8Array(0));
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with long plaintext", () => {
      const nonce = new Uint8Array(12);
      for (let i = 0; i < 12; i++) nonce[i] = 0x60 + i;
      const plaintext = new Uint8Array(1000);
      for (let i = 0; i < plaintext.length; i++) plaintext[i] = i & 0xff;

      const espressoCt = aesGcmSivEncrypt(plaintext, key, nonce);
      const noble = nobleGcmSiv(key, nonce);
      const nobleCt = noble.encrypt(plaintext);
      expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
    });

    it("cross-validation with multiple nonces", () => {
      for (let n = 0; n < 5; n++) {
        const nonce = new Uint8Array(12);
        nonce[0] = n;
        const plaintext = new TextEncoder().encode(`test message ${n}`);

        const espressoCt = aesGcmSivEncrypt(plaintext, key, nonce);
        const noble = nobleGcmSiv(key, nonce);
        const nobleCt = noble.encrypt(plaintext);
        expect(bytesToHex(espressoCt)).toBe(bytesToHex(nobleCt));
      }
    });
  });

  // ──────────────────────────────────────────────
  // Basic Roundtrip (original tests preserved)
  // ──────────────────────────────────────────────

  describe("Basic Roundtrip", () => {
    it("should encrypt and decrypt correctly", () => {
      const key = new Uint8Array(32).fill(0x01);
      const nonce = new Uint8Array(12).fill(0x02);
      const plaintext = new TextEncoder().encode("hello world");

      const ciphertext = aesGcmSivEncrypt(plaintext, key, nonce);
      expect(ciphertext.length).toBe(plaintext.length + 16);

      const decrypted = aesGcmSivDecrypt(ciphertext, key, nonce);
      expect(new TextDecoder().decode(decrypted)).toBe("hello world");
    });
  });
});
