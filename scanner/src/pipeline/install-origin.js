// Where is the running scanner installed, relative to the project being
// worked on? `npx <package>` (without a version) runs a copy it finds in ANY
// ancestor folder's node_modules before it checks the registry. A copy left in
// a home folder (often pinned with a 0.x caret range, which never moves past
// its minor version) is then run silently for months, and every report it
// makes carries that old release's data: stale calibration, old rules, old
// fixes. This module names that case so the CLI can say so. Offline: it only
// reads paths and looks for package.json/.git markers.
import * as fs from 'node:fs';
import * as path from 'node:path';

// The folder that owns the project the user is in: the nearest ancestor of
// `cwd` (inclusive) holding a package.json or a .git entry.
export function projectRootOf(cwd, exists = fs.existsSync) {
  let dir = path.resolve(cwd);
  for (;;) {
    if (exists(path.join(dir, 'package.json')) || exists(path.join(dir, '.git'))) return dir;
    const up = path.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
}

// kind:
//   'source'        not under any node_modules (a checkout or `npm link`)
//   'npx-cache'     npm's own exec cache: what `npx pkg@latest` runs
//   'project'       the project's own node_modules (an intended dependency)
//   'parent-folder' a node_modules in a folder ABOVE the project: the case
//                   that shadows the registry for plain `npx`
//   'other'         anywhere else (a global install, another tree)
export function classifyInstall({ packageDir, cwd, exists = fs.existsSync }) {
  const sep = path.sep;
  const pkg = path.resolve(packageDir);
  const marker = `${sep}node_modules${sep}`;
  const idx = pkg.lastIndexOf(marker);
  if (idx < 0) return { kind: 'source', owner: null };
  // npm's exec cache lives at <cache>/_npx/<hash>/node_modules/...
  if (pkg.includes(`${sep}_npx${sep}`)) return { kind: 'npx-cache', owner: null };
  // The owner is the folder holding the FIRST node_modules in the path (a
  // nested node_modules belongs to the same top-level install).
  const first = pkg.indexOf(marker);
  const owner = pkg.slice(0, first) || sep;
  const here = path.resolve(cwd);
  const root = projectRootOf(here, exists);
  if (root && owner === root) return { kind: 'project', owner };
  if (owner === here) return { kind: 'project', owner };
  const ownerWithSep = owner.endsWith(sep) ? owner : owner + sep;
  if (here.startsWith(ownerWithSep)) return { kind: 'parent-folder', owner };
  return { kind: 'other', owner };
}

export function parentFolderNotice({ kind, owner }, version, packageName = '@clear-capabilities/agentic-security-scanner') {
  if (kind !== 'parent-folder') return null;
  return `running agentic-security ${version}, installed in ${path.join(owner, 'node_modules')}, a folder above this project. ` +
    `Plain npx runs that copy before it checks npm, so you may not be on the latest release. ` +
    `Run \`npx ${packageName}@latest ...\`, or update or remove that install.`;
}
