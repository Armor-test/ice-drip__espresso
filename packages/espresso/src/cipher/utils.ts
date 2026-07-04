/**
 * 清零敏感数据
 */
export function clean(...args: (Uint8Array | Uint32Array | null | undefined)[]): void {
  for (const arg of args) {
    if (arg) {
      arg.fill(0);
    }
  }
}

/**
 * 验证字节数组
 */
export function abytes(data: unknown, length?: number, name?: string): asserts data is Uint8Array {
  if (!(data instanceof Uint8Array)) {
    throw new Error(`${name || 'bytes'}: expected Uint8Array`);
  }
  if (length !== undefined && data.length !== length) {
    throw new Error(`${name || 'bytes'}: expected length ${length}, got ${data.length}`);
  }
}

/**
 * 将 Uint8Array 转换为 Uint32Array（LE 字节序）
 */
export function u32(data: Uint8Array): Uint32Array {
  return new Uint32Array(data.buffer, data.byteOffset, data.length / 4);
}

/**
 * 32 位字节序交换（仅在 BE 平台）
 */
export function swap32IfBE(data: Uint32Array): void {
  // 在浏览器和 Node.js 中通常是 LE，不需要交换
  // 保留此函数以备将来使用
}

/**
 * 检查是否 4 字节对齐
 */
export function isAligned32(data: Uint8Array): boolean {
  return data.byteOffset % 4 === 0;
}

/**
 * 复制字节数组
 */
export function copyBytes(data: Uint8Array): Uint8Array {
  return new Uint8Array(data);
}
