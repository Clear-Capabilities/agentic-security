export interface Item { name: string; inner: Item[] }

export function readItems(source: string, at: number, out: Item[]): number {
  let name = '';
  while (at < source.length) {
    const ch = source[at];
    if (ch === '(') {
      const inner: Item[] = [];
      at = readItems(source, at + 1, inner);
      out.push({ name, inner });
      name = '';
    } else if (ch === ')') {
      return at + 1;
    } else {
      name += ch;
      at += 1;
    }
  }
  return at;
}
