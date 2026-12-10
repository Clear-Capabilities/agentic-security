const WORD = '[a-z]+';
const GAP = '\\s*';
// Each piece is linear; a repeated group of "word then optional gap" lets a run of letters split anywhere.
const LIST = `(?:${WORD}${GAP})+`;
const LINE = new RegExp(`^${LIST}$`);

export function isWordList(text: string): boolean {
  return LINE.test(text);
}
