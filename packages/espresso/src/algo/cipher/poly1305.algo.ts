import { WordArray } from "../../core/word-array";

/**
 * Poly1305 one-time authenticator
 *
 * Reference: https://datatracker.ietf.org/doc/html/rfc7539#section-2.5
 */
export class Poly1305Algo {
  private readonly r = new Uint32Array(5);
  private readonly s = new Uint32Array(4);
  private readonly acc = new Uint32Array(5);

  private readonly block = new Uint8Array(16);
  private blockOffset = 0;

  constructor(key: WordArray) {
    const bytes = this.wordArrayToBytes(key);

    // Clamp r: clear bits 4, 8, 12, 16 of each relevant byte
    const r0 = this.loadLE32(bytes, 0);
    const r1 = this.loadLE32(bytes, 4);
    const r2 = this.loadLE32(bytes, 8);
    const r3 = this.loadLE32(bytes, 12);

    // Clamp per RFC 7539 §2.5.1
    this.r[0] = r0 & 0x0fff_ffff;
    this.r[1] = ((r1 >>> 6) | (r2 << 26)) & 0x0fff_ffff;
    this.r[2] = ((r2 >>> 4) | (r3 << 28)) & 0x0fff_ffff;
    this.r[3] = (r3 >>> 2) & 0x0fff_ffff;
    this.r[4] = 0;

    // s is the second 16 bytes of the key
    this.s[0] = this.loadLE32(bytes, 16);
    this.s[1] = this.loadLE32(bytes, 20);
    this.s[2] = this.loadLE32(bytes, 24);
    this.s[3] = this.loadLE32(bytes, 28);

    this.acc[0] = 0;
    this.acc[1] = 0;
    this.acc[2] = 0;
    this.acc[3] = 0;
    this.acc[4] = 0;
  }

  update(data: WordArray): Poly1305Algo {
    const bytes = this.wordArrayToBytes(data);

    let offset = 0;
    while (offset < bytes.length) {
      const available = bytes.length - offset;
      const space = 16 - this.blockOffset;
      const toCopy = Math.min(available, space);

      for (let i = 0; i < toCopy; i++) {
        this.block[this.blockOffset + i] = bytes[offset + i];
      }

      this.blockOffset += toCopy;
      offset += toCopy;

      if (this.blockOffset === 16) {
        this.processBlock(false);
        this.blockOffset = 0;
      }
    }

    return this;
  }

  digest(): WordArray {
    if (this.blockOffset > 0) {
      this.processBlock(true);
    }

    // Add s and output 16 bytes in little-endian
    const result = new Uint32Array(4);
    let carry = 0;

    for (let i = 0; i < 4; i++) {
      let val = this.acc[i] + this.s[i] + carry;
      result[i] = val & 0xffff_ffff;
      carry = (val / 0x1_00_00_00_00) | 0;
    }

    // Encode as big-endian bytes for WordArray
    const out = new Uint8Array(16);
    for (let i = 0; i < 4; i++) {
      out[i * 4 + 0] = (result[i] >>> 0) & 0xff;
      out[i * 4 + 1] = (result[i] >>> 8) & 0xff;
      out[i * 4 + 2] = (result[i] >>> 16) & 0xff;
      out[i * 4 + 3] = (result[i] >>> 24) & 0xff;
    }

    const words: number[] = [];
    for (let i = 0; i < 16; i += 4) {
      words.push(
        (out[i] << 24) | (out[i + 1] << 16) | (out[i + 2] << 8) | out[i + 3],
      );
    }

    return new WordArray(words, 16);
  }

  /**
   * Process a full 16-byte block (RFC 7539 §2.5.2)
   */
  private processBlock(isFinal: boolean): void {
    // n = block || 0x01 (or 0x00 for final block)
    // Load block as 130-bit little-endian number
    const n0 = this.loadLE32(this.block, 0);
    const n1 = this.loadLE32(this.block, 4);
    const n2 = this.loadLE32(this.block, 8);
    const n3 = this.loadLE32(this.block, 12);

    const h0 = this.acc[0];
    const h1 = this.acc[1];
    const h2 = this.acc[2];
    const h3 = this.acc[3];
    const h4 = this.acc[4];

    const r0 = this.r[0];
    const r1 = this.r[1];
    const r2 = this.r[2];
    const r3 = this.r[3];

    // acc += n (as 130-bit addition)
    let carry = 0;
    let s0 = h0 + n0 + carry;
    carry = (s0 / 0x1_00_00_00_00) | 0;
    s0 &= 0xffff_ffff;

    let s1 = h1 + n1 + carry;
    carry = (s1 / 0x1_00_00_00_00) | 0;
    s1 &= 0xffff_ffff;

    let s2 = h2 + n2 + carry;
    carry = (s2 / 0x1_00_00_00_00) | 0;
    s2 &= 0xffff_ffff;

    let s3 = h3 + n3 + carry;
    carry = (s3 / 0x1_00_00_00_00) | 0;
    s3 &= 0xffff_ffff;

    let s4 = h4 + (isFinal ? 1 : 0) + carry;

    // acc *= r (130-bit × 128-bit → 258-bit), then mod (2^130 - 5)
    // Full multiplication: each limb of acc × each limb of r
    // We only need the low 130 bits, then reduce mod (2^130 - 5)

    const d0 = s0 * r0;
    const d1 = s0 * r1 + s1 * r0;
    const d2 = s0 * r2 + s1 * r1 + s2 * r0;
    const d3 = s0 * r3 + s1 * r2 + s2 * r1 + s3 * r0;
    const d4 = s1 * r3 + s2 * r2 + s3 * r1;
    const d5 = s2 * r3 + s3 * r2;
    const d6 = s3 * r3;

    // Propagate carries through d0-d6
    let dc = 0;

    let t0 = d0 + dc;
    dc = (t0 / 0x1_00_00_00_00) | 0;
    t0 &= 0xffff_ffff;

    let t1 = d1 + dc;
    dc = (t1 / 0x1_00_00_00_00) | 0;
    t1 &= 0xffff_ffff;

    let t2 = d2 + dc;
    dc = (t2 / 0x1_00_00_00_00) | 0;
    t2 &= 0xffff_ffff;

    let t3 = d3 + dc;
    dc = (t3 / 0x1_00_00_00_00) | 0;
    t3 &= 0xffff_ffff;

    let t4 = d4 + dc;
    dc = (t4 / 0x1_00_00_00_00) | 0;
    t4 &= 0xffff_ffff;

    let t5 = d5 + dc;
    dc = (t5 / 0x1_00_00_00_00) | 0;
    t5 &= 0xffff_ffff;

    let t6 = d6 + dc;

    // Now reduce mod (2^130 - 5)
    // t = t6:4:t3:2:t1:0
    // partial = t_high * 5
    // acc = t_low + partial
    const partial0 = t4 * 5;
    const partial1 = t5 * 5;
    const partial2 = t6 * 5;

    let pc = 0;
    let r0a = t0 + partial0 + pc;
    pc = (r0a / 0x1_00_00_00_00) | 0;
    r0a &= 0xffff_ffff;

    let r1a = t1 + partial1 + pc;
    pc = (r1a / 0x1_00_00_00_00) | 0;
    r1a &= 0xffff_ffff;

    let r2a = t2 + partial2 + pc;
    pc = (r2a / 0x1_00_00_00_00) | 0;
    r2a &= 0xffff_ffff;

    let r3a = t3 + pc;
    pc = (r3a / 0x1_00_00_00_00) | 0;
    r3a &= 0xffff_ffff;

    let r4a = t4 + pc;

    // Final subtraction: if acc >= 2^130 - 5, subtract (2^130 - 5)
    // This is equivalent to: if r4a > 0 || (r3a >= 0x40000000 && r2a == 0 && r1a == 0 && r0a == 0)
    // But the standard approach: if r4a > 0, subtract 5 from low 128 bits
    if (r4a > 0 || r3a > 0x3fff_ffff) {
      let sub = r0a - 5;
      let borrow = (sub >> 32) & 1;
      r0a = sub & 0xffff_ffff;

      sub = r1a - borrow;
      borrow = (sub >> 32) & 1;
      r1a = sub & 0xffff_ffff;

      sub = r2a - borrow;
      borrow = (sub >> 32) & 1;
      r2a = sub & 0xffff_ffff;

      sub = r3a - borrow;
      r3a = sub & 0xffff_ffff;
    }

    this.acc[0] = r0a;
    this.acc[1] = r1a;
    this.acc[2] = r2a;
    this.acc[3] = r3a;
    this.acc[4] = r4a > 0 ? 1 : 0;
  }

  private loadLE32(buf: Uint8Array, off: number): number {
    return (
      buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)
    );
  }

  private wordArrayToBytes(wa: WordArray): Uint8Array {
    const bytes = new Uint8Array(wa.sigBytes);
    for (let i = 0; i < wa.sigBytes; i++) {
      bytes[i] = (wa.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
    }
    return bytes;
  }
}
