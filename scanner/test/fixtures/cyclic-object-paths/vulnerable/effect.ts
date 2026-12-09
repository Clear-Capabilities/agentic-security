import { exec } from 'child_process';
import express from 'express';

const PHASES = [0, 1, 2, 3];
const PROTO = { value: undefined };
const app = express();

// Each node points back at its owner, the owner holds every node, and a node's signal points at the node: a cycle of fields.
export class Sequence extends Base {
  nodes: any[] = [];
  hooks: any[] = [];

  constructor(impl: any, effectHooks: any[], view: any, injector: any, snapshot: any) {
    super(impl, view, injector, snapshot);
    for (const phase of PHASES) {
      const effectHook = effectHooks[phase];
      if (effectHook === undefined) {
        continue;
      }
      const node = Object.create(PROTO);
      node.sequence = this;
      node.phase = phase;
      node.userFn = effectHook;
      node.signal = () => node.value;
      node.signal[SIGNAL] = node;
      this.nodes[phase] = node;
      this.hooks[phase] = (value: any) => node.phaseFn(value);
    }
  }
}

app.get('/run', (req, res) => {
  exec('ls ' + req.query.dir, (err, out) => res.send(out));
});
