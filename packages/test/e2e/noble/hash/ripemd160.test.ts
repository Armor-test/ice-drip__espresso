import { RIPEMD160 } from "@kaffee/espresso";
import { ripemd160 } from "@noble/hashes/legacy.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("ripemd160 noble and espresso produce same hash", () => {
  const input = "Cross-library hash test";
  const data = strToBytes(input);

  const espressoHash = RIPEMD160(input).toString();
  const nobleHash = bytesToHex(ripemd160(data));

  expect(espressoHash).toBe(nobleHash);
});

test("ripemd160 empty input", () => {
  const input = "";
  const data = new Uint8Array(0);

  const espressoHash = RIPEMD160(input).toString();
  const nobleHash = bytesToHex(ripemd160(data));

  expect(espressoHash).toBe(nobleHash);
});

test("ripemd160 long input", () => {
  const input = "A".repeat(1000);
  const data = strToBytes(input);

  const espressoHash = RIPEMD160(input).toString();
  const nobleHash = bytesToHex(ripemd160(data));

  expect(espressoHash).toBe(nobleHash);
});
