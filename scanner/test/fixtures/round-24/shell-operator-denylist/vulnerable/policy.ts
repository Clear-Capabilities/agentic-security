const CHAINING = [';', '&&', '||', '|', '`', '$('];

export function isSingleCommand(command: string): boolean {
  return !CHAINING.some((token) => command.includes(token));
}
