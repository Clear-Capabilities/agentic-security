export function stripHtml(value: string): string {
  return value.replace(/<script[\s\S]*?<\/script>|<.*?>/g, '');
}

export function plain(value: string): string {
  return value.replaceAll(/<\/?.+?>/g, "");
}
