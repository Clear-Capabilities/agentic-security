// POSITIVE: TOCTOU. existsSync then readFileSync on the same path, where the path is in a shared temporary
// directory and named by the request: another local user can swap the file between the check and the read.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function readUpload(req, res) {
  const target = path.join(os.tmpdir(), req.query.name);
  if (fs.existsSync(target)) {
    return res.send(fs.readFileSync(target, 'utf8'));
  }
  return res.status(404).end();
}
