const BLOCK_SIZE = 16;

export class POLYVAL {
  private h: Uint8Array;
  private state: Uint8Array;

  constructor(key: Uint8Array) {
    this.h = key;
    this.state = new Uint8Array(BLOCK_SIZE);
  }

  update(data: Uint8Array): void {
    for (let i = 0; i < data.length; i += BLOCK_SIZE) {
      const block = data.slice(i, Math.min(i + BLOCK_SIZE, data.length));
      for (let j = 0; j < block.length; j++) {
        this.state[j] ^= block[j];
      }
      this.state = this.clmul(this.state, this.h);
    }
  }

  digest(): Uint8Array {
    return this.state;
  }

  private clmul(x: Uint8Array, y: Uint8Array): Uint8Array {
    let z = new Uint8Array(BLOCK_SIZE);
    let v = new Uint8Array(y);

    for (let i = 0; i < 128; i++) {
      if ((x[i >> 3] & (1 << (i % 8))) !== 0) {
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
}

export function polyval(key: Uint8Array, data: Uint8Array): Uint8Array {
  const p = new POLYVAL(key);
  p.update(data);
  return p.digest();
}
