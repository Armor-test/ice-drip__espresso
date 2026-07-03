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

    this.counter = 0;
    this.state = [
      0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
      keyWords[0], keyWords[1], keyWords[2], keyWords[3],
      keyWords[4], keyWords[5], keyWords[6], keyWords[7],
      this.counter,
      ivWords[0] || 0, ivWords[1] || 0, ivWords[2] || 0,
    ];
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

    for (let i = 0; i < 16; i++) {
      M[offset + i] ^= keystream[i];
    }

    this.counter++;
    this.state[12] = this.counter;
  }
}
