export function fieldName(block: Buffer, from: number, size: number): string {
  return block.subarray(from, from + size).toString('utf8').replace(/\0.*/, '');
}
