import express from 'express';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { buildServer } from './tools.js';

export function serve(port: number, token: string) {
  const app = express();
  const server = buildServer();
  app.use((req, res, next) => {
    if (req.headers.authorization !== `Bearer ${token}`) { res.status(401).end(); return; }
    next();
  });
  let transport: SSEServerTransport | null = null;
  app.get('/events', (_req, res) => {
    transport = new SSEServerTransport('/messages', res);
    server.connect(transport);
  });
  app.post('/messages', (req, res) => { transport?.handlePostMessage(req, res); });
  app.listen(port, '127.0.0.1', () => {
    console.error(`tools ready on ${port}`);
  });
}
