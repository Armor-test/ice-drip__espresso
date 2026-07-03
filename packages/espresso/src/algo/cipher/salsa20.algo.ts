const ROUND_COUNT = 20;

export class Salsa20Algo {
  private key: Uint8Array;
  private iv: Uint8Array;
  private counter: Uint32Array;

  constructor(key: Uint8Array, iv: Uint8Array) {
    this.key = key;
    this.iv = iv;
    this.counter = new Uint32Array([1, 0]);
  }

  encrypt(data: Uint8Array): Uint8Array {
    const result = new Uint8Array(data.length);
    const block = new Uint8Array(64);

    for (let i = 0; i < data.length; i += 64) {
      this.generateBlock(block);
      const len = Math.min(64, data.length - i);
      for (let j = 0; j < len; j++) {
        result[i + j] = data[i + j] ^ block[j];
      }
      this.incrementCounter();
    }

    return result;
  }

  private generateBlock(out: Uint8Array): void {
    const state = new Uint32Array(16);

    // Constants ("expand 32-byte k")
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    // Key (256 bits = 8 words)
    for (let i = 0; i < 8; i++) {
      state[4 + i] = this.readLE32(this.key, i * 4);
    }

    // Counter
    state[12] = this.counter[0];
    state[13] = this.counter[1];

    // IV
    state[14] = this.readLE32(this.iv, 0);
    state[15] = this.readLE32(this.iv, 4);

    // Rounds (10 double rounds = 20 rounds)
    const working = new Uint32Array(state);
    for (let i = 0; i < ROUND_COUNT; i += 2) {
      // Column rounds
      this.quarterRound(working, 0, 4, 8, 12);
      this.quarterRound(working, 1, 5, 9, 13);
      this.quarterRound(working, 2, 6, 10, 14);
      this.quarterRound(working, 3, 7, 11, 15);
      // Diagonal rounds
      this.quarterRound(working, 0, 5, 10, 15);
      this.quarterRound(working, 1, 6, 11, 12);
      this.quarterRound(working, 2, 7, 8, 13);
      this.quarterRound(working, 3, 4, 9, 14);
    }

    // Add original state
    for (let i = 0; i < 16; i++) {
      working[i] = (working[i] + state[i]) | 0;
    }

    // Write output in little-endian
    for (let i = 0; i < 16; i++) {
      this.writeLE32(out, i * 4, working[i]);
    }
  }

  private quarterRound(state: Uint32Array, a: number, b: number, c: number, d: number): void {
    state[a] = (state[a] + state[b]) | 0;
    state[d] = rotateLeft(state[d] ^ state[a], 16);
    state[c] = (state[c] + state[d]) | 0;
    state[b] = rotateLeft(state[b] ^ state[c], 12);
    state[a] = (state[a] + state[b]) | 0;
    state[d] = rotateLeft(state[d] ^ state[a], 8);
    state[c] = (state[c] + state[d]) | 0;
    state[b] = rotateLeft(state[b] ^ state[c], 7);
  }

  private incrementCounter(): void {
    if (++this.counter[0] === 0) {
      this.counter[1]++;
    }
  }

  private readLE32(buf: Uint8Array, offset: number): number {
    return (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0;
  }

  private writeLE32(buf: Uint8Array, offset: number, value: number): void {
    buf[offset] = value & 0xff;
    buf[offset + 1] = (value >>> 8) & 0xff;
    buf[offset + 2] = (value >>> 16) & 0xff;
    buf[offset + 3] = (value >>> 24) & 0xff;
  }
}

function rotateLeft(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}
