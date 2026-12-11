export interface Item { name: string; inner: Item[] }

// An explicit stack: the nesting of the text costs memory on the heap, never call frames.
export function readItems(source: string): Item[] {
  const root: Item[] = [];
  const open: Item[][] = [root];
  let name = '';
  for (let at = 0; at < source.length; at++) {
    const ch = source[at];
    if (ch === '(') {
      const item: Item = { name, inner: [] };
      open[open.length - 1].push(item);
      open.push(item.inner);
      name = '';
    } else if (ch === ')') {
      if (open.length > 1) open.pop();
    } else {
      name += ch;
    }
  }
  return root;
}
