const WORD = '[a-z]+';
const GAP = '\\s+';
// The gap is required and cannot be a letter, so each word ends in exactly one place.
const LIST = `(?:${WORD}${GAP})+`;
const LINE = new RegExp(`^${LIST}$`);

export function isWordList(text: string): boolean {
  return LINE.test(text);
}
