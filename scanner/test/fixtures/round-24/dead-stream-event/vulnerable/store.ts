import { createReadStream } from 'node:fs';

export async function readObject(pool: { acquire(): Promise<{ release(): void }> }, file: string) {
  const lease = await pool.acquire();
  const stream = createReadStream(file);
  stream.on('finished', () => lease.release());
  return stream;
}
