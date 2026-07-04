import { Salsa20Algo } from "../../espresso/src/algo/cipher/salsa20.algo";

describe("Salsa20", () => {
  it("should encrypt and decrypt correctly", () => {
    const key = new Uint8Array(32).fill(0x01);
    const iv = new Uint8Array(8).fill(0x02);
    const plaintext = new TextEncoder().encode("hello world");

    const cipher = new Salsa20Algo(key, iv);
    const ciphertext = cipher.encrypt(plaintext);

    const decipher = new Salsa20Algo(key, iv);
    const decrypted = decipher.encrypt(ciphertext);

    expect(new TextDecoder().decode(decrypted)).toBe("hello world");
  });
});
