import { hash } from "@kaffee/espresso";
import { md5 } from "@noble/hashes/legacy.js";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

function strToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

test("md5 noble and espresso produce same hash", () => {
  const data = strToBytes("Cross-library hash test");

  const espressoHash = hash("md5", data) as string;
  const nobleHash = bytesToHex(md5(data));

  expect(espressoHash).toBe(nobleHash);
});

test("md5 empty input", () => {
  const data = new Uint8Array(0);

  const espressoHash = hash("md5", data) as string;
  const nobleHash = bytesToHex(md5(data));

  expect(espressoHash).toBe(nobleHash);
});

test("md5 long input", () => {
  const data = new Uint8Array(1000);
  for (let i = 0; i < 1000; i++) data[i] = i & 0xff;

  const espressoHash = hash("md5", data) as string;
  const nobleHash = bytesToHex(md5(data));

  expect(espressoHash).toBe(nobleHash);
});
