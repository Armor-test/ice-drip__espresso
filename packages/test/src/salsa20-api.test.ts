import { salsa20Encrypt, xsalsa20Encrypt } from "@kaffee/espresso";

describe("Salsa20 API", () => {
  it("should encrypt with 8-byte IV", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(8).fill(0x02);
    const plaintext = new TextEncoder().encode("test");

    const ciphertext = salsa20Encrypt(plaintext, key, iv);
    const decrypted = salsa20Encrypt(ciphertext, key, iv);
    expect(new TextDecoder().decode(decrypted)).toBe("test");
  });

  it("should encrypt with 24-byte IV (XSalsa20)", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(24).fill(0x02);
    const plaintext = new TextEncoder().encode("test");

    const ciphertext = xsalsa20Encrypt(plaintext, key, iv);
    const decrypted = xsalsa20Encrypt(ciphertext, key, iv);
    expect(new TextDecoder().decode(decrypted)).toBe("test");
  });
});
