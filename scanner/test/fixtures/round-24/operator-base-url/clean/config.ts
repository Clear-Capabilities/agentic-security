// The deployment's base URL and sub-path, read the way a typed project reads them: through one helper, with optional chaining.
export const setting = (name: string): string | undefined => {
  return typeof process !== 'undefined' ? process?.env?.[name] : undefined;
};
export const appUrl = () => setting('APP_URL') ?? 'http://localhost:3000';
export const basePath = (): string => {
  const explicit = setting('BASE_PATH');
  if (explicit) {
    return explicit.replace(/\/$/, '');
  }
  try {
    return new URL(appUrl()).pathname.replace(/\/$/, '');
  } catch {
    return '';
  }
};
export const withBase = (path: string): string => {
  return `${basePath()}${path}`;
};
export const teamPath = (team: string) => `/t/${team}/signin`;
export const teamUrl = (team: string) => appUrl() + teamPath(team);
