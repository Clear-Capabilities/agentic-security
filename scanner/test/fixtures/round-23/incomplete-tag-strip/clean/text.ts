export function stripHtml(value: string): string {
  return value.replace(/<[^>]*>/g, '');
}

export function dotAll(value: string): string {
  return value.replace(/<.*?>/gs, '');
}

export function either(value: string): string {
  return value.replace(/<(?:.|\n)*?>/g, '');
}

// A replacement by something other than nothing is not a removal.
export function mark(value: string): string {
  return value.replace(/<.*?>/g, '[tag]');
}

export function comments(value: string): string {
  return value.replace(/<!--.*?-->/g, '');
}

export function arrows(value: string): string {
  return value.replace(/a < b.*/g, '').replace(/<br\s*\/?>/g, '');
}
