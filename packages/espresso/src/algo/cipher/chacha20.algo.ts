import { StreamCipher } from "../../core/cipher/stream-cipher";
import { WordArray } from "../../core/word-array";
import { BufferedBlockAlgorithmConfig } from "../../typings/core/buffered-block-algorithm.typing";

export class ChaCha20Algo extends StreamCipher {
  public static keySize = 256 / 32;
  public static ivSize = 96 / 32;

  blockSize = 16;

  private counter!: number;
  private state!: number[];

  constructor(xformMode: number, key: WordArray, cfg?: BufferedBlockAlgorithmConfig) {
    super(xformMode, key, cfg);
    this.reset();
  }

  reset(): void {
    super.reset();
    const keyWords = this.key.words;
    const iv = this.cfg.iv;
    const ivWords = iv ? iv.words : [0, 0, 0];

    // Swap endianness for key words (WordArray stores big-endian, ChaCha20 expects little-endian)
    const key0 = this.swapEndian(keyWords[0] || 0);
    const key1 = this.swapEndian(keyWords[1] || 0);
    const key2 = this.swapEndian(keyWords[2] || 0);
    const key3 = this.swapEndian(keyWords[3] || 0);
    const key4 = this.swapEndian(keyWords[4] || 0);
    const key5 = this.swapEndian(keyWords[5] || 0);
    const key6 = this.swapEndian(keyWords[6] || 0);
    const key7 = this.swapEndian(keyWords[7] || 0);

    // Swap endianness for IV words
    const iv0 = this.swapEndian(ivWords[0] || 0);
    const iv1 = this.swapEndian(ivWords[1] || 0);
    const iv2 = this.swapEndian(ivWords[2] || 0);

    // Initial counter (default 0, can be overridden via cfg.counter)
    this.counter = (this.cfg as any).counter || 0;
    this.state = [
      0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
      key0, key1, key2, key3,
      key4, key5, key6, key7,
      this.counter,
      iv0, iv1, iv2,
    ];
  }

  private swapEndian(word: number): number {
    return ((word << 24) | ((word << 8) & 0xff0000) | ((word >>> 8) & 0xff00) | (word >>> 24)) >>> 0;
  }

  private quarterRound(
    state: number[],
    a: number,
    b: number,
    c: number,
    d: number,
  ): void {
    let sa = state[a];
    let sb = state[b];
    let sc = state[c];
    let sd = state[d];

    sa = (sa + sb) >>> 0;
    sd ^= sa;
    sd = ((sd << 16) | (sd >>> 16)) >>> 0;

    sc = (sc + sd) >>> 0;
    sb ^= sc;
    sb = ((sb << 12) | (sb >>> 20)) >>> 0;

    sa = (sa + sb) >>> 0;
    sd ^= sa;
    sd = ((sd << 8) | (sd >>> 24)) >>> 0;

    sc = (sc + sd) >>> 0;
    sb ^= sc;
    sb = ((sb << 7) | (sb >>> 25)) >>> 0;

    state[a] = sa;
    state[b] = sb;
    state[c] = sc;
    state[d] = sd;
  }

  private blockFunction(): number[] {
    const workingState = this.state.slice();

    for (let i = 0; i < 10; i++) {
      this.quarterRound(workingState, 0, 4, 8, 12);
      this.quarterRound(workingState, 1, 5, 9, 13);
      this.quarterRound(workingState, 2, 6, 10, 14);
      this.quarterRound(workingState, 3, 7, 11, 15);

      this.quarterRound(workingState, 0, 5, 10, 15);
      this.quarterRound(workingState, 1, 6, 11, 12);
      this.quarterRound(workingState, 2, 7, 8, 13);
      this.quarterRound(workingState, 3, 4, 9, 14);
    }

    const output = new Array(16);
    for (let i = 0; i < 16; i++) {
      output[i] = (workingState[i] + this.state[i]) >>> 0;
    }

    return output;
  }

  doProcessBlock(M: number[], offset: number): void {
    const keystream = this.blockFunction();

    // Swap endianness of keystream words before XOR (keystream is little-endian, M is big-endian)
    for (let i = 0; i < 16; i++) {
      const keystreamBE = this.swapEndian(keystream[i]);
      M[offset + i] ^= keystreamBE;
    }

    this.counter++;
    this.state[12] = this.counter;
  }
}
