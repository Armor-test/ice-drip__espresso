import { hash } from "@kaffee/espresso";
import { sha512 } from "@noble/hashes/sha2.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("sha512 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");

  const espressoHash = hash("sha512", data) as string;
  const nobleHash = bytesToHex(sha512(data));

  expect(espressoHash).toBe(nobleHash);
});

test("sha512 empty input", () => {
  const data = new Uint8Array(0);

  const espressoHash = hash("sha512", data) as string;
  const nobleHash = bytesToHex(sha512(data));

  expect(espressoHash).toBe(nobleHash);
});

test("sha512 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;

  const espressoHash = hash("sha512", data) as string;
  const nobleHash = bytesToHex(sha512(data));

  expect(espressoHash).toBe(nobleHash);
});
