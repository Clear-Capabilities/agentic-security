export function fieldName(block: Buffer, from: number, size: number): string {
  return block.subarray(from, from + size).toString('utf8').replace(/\0.*/s, '');
}

export function fieldNameByIndex(block: Buffer, from: number, size: number): string {
  const text = block.subarray(from, from + size).toString('utf8');
  const end = text.indexOf('\0');
  return end === -1 ? text : text.slice(0, end);
}
