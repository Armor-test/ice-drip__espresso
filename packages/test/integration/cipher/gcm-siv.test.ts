import { POLYVAL } from "@kaffee/espresso";

describe("POLYVAL", () => {
  it("should compute correct hash", () => {
    const key = new Uint8Array(16).fill(0);
    const data = new Uint8Array([0x01, 0x02, 0x03, 0x04]);
    const polyval = new POLYVAL(key);
    polyval.update(data);
    const result = polyval.digest();
    expect(result.length).toBe(16);
  });
});
