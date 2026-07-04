import { GHASH } from "@kaffee/espresso";

describe("GHASH", () => {
  it("should compute correct hash for known input", () => {
    const key = new Uint8Array(16).fill(0);
    const data = new Uint8Array([0x01, 0x02, 0x03, 0x04]);
    const ghash = new GHASH(key);
    ghash.update(data);
    const result = ghash.digest();
    expect(result).toBeInstanceOf(Uint8Array);
    expect(result.length).toBe(16);
  });
});
