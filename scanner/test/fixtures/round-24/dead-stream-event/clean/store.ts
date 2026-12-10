import { createReadStream } from 'node:fs';
import { EventEmitter } from 'node:events';

export async function readObject(pool: { acquire(): Promise<{ release(): void }> }, file: string) {
  const lease = await pool.acquire();
  const stream = createReadStream(file);
  stream.once('close', () => lease.release());
  return stream;
}

// A job runner with its own protocol does emit 'finished'.
export class Job extends EventEmitter {
  run() { this.emit('finished'); }
}
export function watch(job: Job, done: () => void) {
  job.on('finished', () => done());
}
