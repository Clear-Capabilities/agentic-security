import express from 'express';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { buildServer } from './tools.js';

export function serve(port: number) {
  const app = express();
  const server = buildServer();
  let transport: SSEServerTransport | null = null;
  app.get('/events', (_req, res) => {
    transport = new SSEServerTransport('/messages', res);
    server.connect(transport);
  });
  app.post('/messages', (req, res) => { transport?.handlePostMessage(req, res); });
  app.listen(port, () => {
    console.error(`tools ready on ${port}`);
  });
}
