import { Salsa20Algo } from "../algo/cipher/salsa20.algo";

export function salsa20Encrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
): Uint8Array {
  if (iv.length !== 8) {
    throw new Error("Salsa20: IV must be 8 bytes");
  }
  const cipher = new Salsa20Algo(key, iv);
  return cipher.encrypt(data);
}

export function salsa20Decrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
): Uint8Array {
  return salsa20Encrypt(data, key, iv);
}

export function xsalsa20Encrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
): Uint8Array {
  if (iv.length !== 24) {
    throw new Error("XSalsa20: IV must be 24 bytes");
  }

  // HSalsa20 to derive 32-byte key
  const hsalsa = new Salsa20Algo(key, iv.slice(0, 8));
  const derived = hsalsa.encrypt(new Uint8Array(64));

  // Use first 32 bytes as new key, last 16 bytes as nonce
  const newKey = derived.slice(0, 32);
  const newIv = derived.slice(16, 24);

  const cipher = new Salsa20Algo(newKey, newIv);
  return cipher.encrypt(data);
}

export function xsalsa20Decrypt(
  data: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array,
): Uint8Array {
  return xsalsa20Encrypt(data, key, iv);
}
