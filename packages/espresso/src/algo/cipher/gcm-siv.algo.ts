/**
 * POLYVAL implementation per RFC 8452.
 * Implemented as GHASH with byte-reversal conversions.
 * Matches noble-ciphers _polyval.ts exactly.
 */

const BLOCK_SIZE = 16;

// GF(2^128) reduction polynomial for GHASH
const POLY = 0xe1;

// Byte swap a 32-bit number
function bswap(n: number): number {
  return (
    (((n >>> 0) & 0xff) << 24) |
    (((n >>> 8) & 0xff) << 16) |
    (((n >>> 16) & 0xff) << 8) |
    ((n >>> 24) & 0xff)
  );
}

// v = 2*v mod (x^128 + x^7 + x^2 + x + 1)
function mul2(s0: number, s1: number, s2: number, s3: number) {
  const hiBit = s3 & 1;
  return {
    s3: (s2 << 31) | (s3 >>> 1),
    s2: (s1 << 31) | (s2 >>> 1),
    s1: (s0 << 31) | (s1 >>> 1),
    s0: (s0 >>> 1) ^ ((POLY << 24) & -(hiBit & 1)),
  };
}

interface Value { s0: number; s1: number; s2: number; s3: number }

/**
 * GHASH in GF(2^128) with precomputed doubled-key table.
 * Matches noble-ciphers GHASH class exactly.
 */
class GHASH {
  protected s0 = 0;
  protected s1 = 0;
  protected s2 = 0;
  protected s3 = 0;
  protected t: Value[];

  constructor(key: Uint8Array) {
    const kb = new Uint8Array(key);
    const kView = new DataView(kb.buffer, kb.byteOffset, kb.byteLength);
    let k0 = kView.getUint32(0, false);
    let k1 = kView.getUint32(4, false);
    let k2 = kView.getUint32(8, false);
    let k3 = kView.getUint32(12, false);

    const doubles: Value[] = [];
    for (let i = 0; i < 128; i++) {
      doubles.push({ s0: bswap(k0), s1: bswap(k1), s2: bswap(k2), s3: bswap(k3) });
      ({ s0: k0, s1: k1, s2: k2, s3: k3 } = mul2(k0, k1, k2, k3));
    }

    // Precompute window table (W=2, 64 windows of 4 entries each)
    const W = 2;
    const windows = 128 / W;
    const windowSize = 1 << W;
    const items: Value[] = [];
    for (let w = 0; w < windows; w++) {
      for (let byte = 0; byte < windowSize; byte++) {
        let s0 = 0, s1 = 0, s2 = 0, s3 = 0;
        for (let j = 0; j < W; j++) {
          const bit = (byte >>> (W - j - 1)) & 1;
          if (!bit) continue;
          const d = doubles[W * w + j];
          s0 ^= d.s0; s1 ^= d.s1; s2 ^= d.s2; s3 ^= d.s3;
        }
        items.push({ s0, s1, s2, s3 });
      }
    }
    this.t = items;
  }

  protected _updateBlock(s0: number, s1: number, s2: number, s3: number): void {
    s0 ^= this.s0;
    s1 ^= this.s1;
    s2 ^= this.s2;
    s3 ^= this.s3;
    const { t } = this;
    const W = 2;
    const windowSize = 1 << W;
    const mask = windowSize - 1;
    let o0 = 0, o1 = 0, o2 = 0, o3 = 0;
    let w = 0;
    for (const num of [s0, s1, s2, s3]) {
      for (let bytePos = 0; bytePos < 4; bytePos++) {
        const byte = (num >>> (8 * bytePos)) & 0xff;
        for (let bitPos = 8 / W - 1; bitPos >= 0; bitPos--) {
          const bit = (byte >>> (W * bitPos)) & mask;
          const e = t[w * windowSize + bit];
          o0 ^= e.s0; o1 ^= e.s1; o2 ^= e.s2; o3 ^= e.s3;
          w += 1;
        }
      }
    }
    this.s0 = o0;
    this.s1 = o1;
    this.s2 = o2;
    this.s3 = o3;
  }

  update(data: Uint8Array): void {
    const b32 = new Uint32Array(data.buffer, data.byteOffset, data.byteLength >>> 2);
    const blocks = Math.floor(data.length / BLOCK_SIZE);
    const left = data.length % BLOCK_SIZE;
    // On LE systems, swap8IfBE is a no-op, so we pass words directly
    // On BE systems, we would need to byte-swap
    for (let i = 0; i < blocks; i++) {
      this._updateBlock(
        b32[i * 4 + 0],
        b32[i * 4 + 1],
        b32[i * 4 + 2],
        b32[i * 4 + 3]
      );
    }
    if (left) {
      const padded = new Uint8Array(BLOCK_SIZE);
      padded.set(data.subarray(blocks * BLOCK_SIZE));
      const p32 = new Uint32Array(padded.buffer);
      this._updateBlock(
        p32[0],
        p32[1],
        p32[2],
        p32[3]
      );
    }
  }

  digest(): Uint8Array {
    const out = new Uint8Array(BLOCK_SIZE);
    const o32 = new Uint32Array(out.buffer);
    o32[0] = this.s0;
    o32[1] = this.s1;
    o32[2] = this.s2;
    o32[3] = this.s3;
    // On LE systems, swap32IfBE is a no-op, so we write directly
    // On BE systems, we would need to byte-swap
    return out;
  }
}

/**
 * mulX_GHASH(ByteReverse(H)) per RFC 8452 Appendix A.
 */
function toGHASHKey(key: Uint8Array): Uint8Array {
  const k = new Uint8Array(key);
  k.reverse();
  const hiBit = k[k.length - 1] & 1;
  let carry = 0;
  for (let i = 0; i < k.length; i++) {
    const t = k[i];
    k[i] = (t >>> 1) | carry;
    carry = (t & 1) << 7;
  }
  k[0] ^= -hiBit & 0xe1;
  return k;
}

/**
 * POLYVAL extends GHASH with byte-reversal conversions per RFC 8452.
 * Matches noble-ciphers Polyval class exactly.
 */
export class POLYVAL extends GHASH {
  constructor(key: Uint8Array) {
    const ghKey = toGHASHKey(key);
    super(ghKey);
  }

  update(data: Uint8Array): void {
    const b32 = new Uint32Array(data.buffer, data.byteOffset, data.byteLength >>> 2);
    const blocks = Math.floor(data.length / BLOCK_SIZE);
    const left = data.length % BLOCK_SIZE;
    // POLYVAL uses swap8IfLE which byte-swaps on LE systems
    // and reverses 32-bit word order
    for (let i = 0; i < blocks; i++) {
      this._updateBlock(
        bswap(b32[i * 4 + 3]),
        bswap(b32[i * 4 + 2]),
        bswap(b32[i * 4 + 1]),
        bswap(b32[i * 4 + 0])
      );
    }
    if (left) {
      const padded = new Uint8Array(BLOCK_SIZE);
      padded.set(data.subarray(blocks * BLOCK_SIZE));
      const p32 = new Uint32Array(padded.buffer);
      this._updateBlock(
        bswap(p32[3]),
        bswap(p32[2]),
        bswap(p32[1]),
        bswap(p32[0])
      );
    }
  }

  digest(): Uint8Array {
    const out = new Uint8Array(BLOCK_SIZE);
    const o32 = new Uint32Array(out.buffer);
    o32[0] = this.s0;
    o32[1] = this.s1;
    o32[2] = this.s2;
    o32[3] = this.s3;
    // On LE systems, swap32IfBE is a no-op
    // Then reverse the entire output per RFC 8452
    out.reverse();
    return out;
  }
}

export function polyval(key: Uint8Array, data: Uint8Array): Uint8Array {
  const p = new POLYVAL(key);
  p.update(data);
  return p.digest();
}
