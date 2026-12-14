// A one-parameter route handler with a non-conventional parameter name is a request handler only when the receiver it is
// registered on is established as a web application or router of an imported framework. A one-argument callback after a
// path-shaped string on any other object (a map, a cache client) gains no request semantics.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runFullScan } from '../src/engine.js';
import { establishedWebReceivers } from '../src/ir/py-module-aliases.js';
import { parseJsFile } from '../src/ir/parser-js.js';

const HELPER = "import { exec } from 'child_process';\nexport function listDir(name: string, cb: (s: string) => void) {\n  exec('ls ' + name, (_e, out) => cb(out));\n}\n";
const flows = async (prelude, reg) => {
  const files = { 'src/app.ts': `import { listDir } from './helper';\n${prelude}${reg}\n`, 'src/helper.ts': HELPER };
  const r = await runFullScan({ fileContents: files, scanRoot: null, provenance: false, deep: true, deepInCi: true }, () => {});
  return (r.findings || []).filter((f) => f.parser === 'IR-TAINT' && /78/.test(String(f.cwe)) && f.file === 'src/helper.ts').length;
};
const oneParam = (recv) => `${recv}.get('/ls', (inbound) => {\n  listDir(String(inbound.query.name), () => {});\n});`;

test('a one-parameter renamed handler on an express application or router is a request handler', async () => {
  assert.ok(await flows("import express from 'express';\nconst app = express();\n", oneParam('app')) >= 1, 'express()');
  assert.ok(await flows("import express from 'express';\nconst router = express.Router();\n", oneParam('router')) >= 1, 'express.Router()');
  assert.ok(await flows("import { Router } from 'express';\nconst router = Router();\n", oneParam('router')) >= 1, 'an imported Router()');
  assert.ok(await flows("const express = require('express');\nconst api = express.Router();\n", oneParam('api')) >= 1, 'required express');
  assert.ok(await flows("import Fastify from 'fastify';\nconst server = Fastify();\n", oneParam('server')) >= 1, 'fastify()');
});

test('a one-parameter callback after a path on a map or cache client is not a request handler', async () => {
  assert.equal(await flows('const cache = new Map();\n', oneParam('cache')), 0, 'a Map');
  assert.equal(await flows("import Redis from 'ioredis';\nconst client = new Redis();\n", oneParam('client')), 0, 'a cache client');
  assert.equal(await flows("import express from 'express';\nlet app = express();\napp = new Map();\n", oneParam('app')), 0, 'rebound to something else');
  assert.equal(await flows('', oneParam('app')), 0, 'a receiver nothing establishes');
});

test('the established receivers are the names bound only to a framework factory imported from its package', () => {
  const names = (code) => [...establishedWebReceivers(parseJsFile('a.ts', code), code)].sort();
  assert.deepEqual(names("import express, { Router } from 'express';\nimport Koa from 'koa';\nimport KoaRouter from '@koa/router';\nconst app = express();\nconst r1 = express.Router();\nconst r2 = Router();\nconst k = new Koa();\nconst kr = new KoaRouter();\nconst m = new Map();\nconst x = express.static('/p');\n"), ['app', 'k', 'kr', 'r1', 'r2']);
  assert.deepEqual(names("function express() { return new Map(); }\nconst app = express();\n"), [], 'a local function of that name is not the framework');
});
