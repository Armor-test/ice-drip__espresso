const BLOCK_SIZE = 16;

/**
 * GF(2^128) multiplication for GHASH.
 * Bit ordering: x[i>>3] bit (7 - i&7) is polynomial coefficient x^(127-i).
 */
function gfMul(x: Uint8Array, y: Uint8Array): Uint8Array {
  const z = new Uint8Array(BLOCK_SIZE);
  const v = new Uint8Array(y);

  for (let i = 0; i < 128; i++) {
    if ((x[i >> 3] & (1 << (7 - (i & 7)))) !== 0) {
      for (let j = 0; j < BLOCK_SIZE; j++) {
        z[j] ^= v[j];
      }
    }

    const carry = v[15] & 1;
    for (let j = 15; j > 0; j--) {
      v[j] = (v[j] >>> 1) | ((v[j - 1] & 1) << 7);
    }
    v[0] = v[0] >>> 1;

    if (carry) {
      v[0] ^= 0xe1;
    }
  }

  return z;
}

/**
 * GHASH — streaming accumulator with block-level buffering.
 * Partial blocks at the end of each update() call are zero-padded and
 * processed immediately, so consecutive update() calls never share buffer state.
 */
export class GHASH {
  private h: Uint8Array;
  private state: Uint8Array;
  private buffer: Uint8Array;
  private bufferLen: number;

  constructor(h: Uint8Array) {
    this.h = h;
    this.state = new Uint8Array(BLOCK_SIZE);
    this.buffer = new Uint8Array(BLOCK_SIZE);
    this.bufferLen = 0;
  }

  update(data: Uint8Array): void {
    let offset = 0;

    // Flush any leftover bytes from a previous incomplete block.
    // This can only happen if a prior update() call was interrupted mid-block,
    // which doesn't occur in normal GCM usage (each update() processes its
    // partial trailing block immediately below).
    if (this.bufferLen > 0) {
      const remaining = BLOCK_SIZE - this.bufferLen;
      const take = Math.min(remaining, data.length);
      this.buffer.set(data.subarray(0, take), this.bufferLen);
      this.bufferLen += take;
      offset += take;

      if (this.bufferLen === BLOCK_SIZE) {
        this.processBlock(this.buffer);
        this.bufferLen = 0;
      }
    }

    // Process all complete 16-byte blocks
    while (offset + BLOCK_SIZE <= data.length) {
      this.processBlock(data.subarray(offset, offset + BLOCK_SIZE));
      offset += BLOCK_SIZE;
    }

    // Handle remaining bytes: zero-pad and process immediately
    const left = data.length - offset;
    if (left > 0) {
      this.buffer.fill(0);
      this.buffer.set(data.subarray(offset), 0);
      this.processBlock(this.buffer);
    }
  }

  private processBlock(block: Uint8Array): void {
    for (let j = 0; j < BLOCK_SIZE; j++) {
      this.state[j] ^= block[j];
    }
    this.state = gfMul(this.state, this.h);
  }

  digest(): Uint8Array {
    return this.state;
  }
}

/**
 * Convenience one-shot function.
 */
export function ghash(key: Uint8Array, data: Uint8Array): Uint8Array {
  const g = new GHASH(key);
  g.update(data);
  return g.digest();
}
