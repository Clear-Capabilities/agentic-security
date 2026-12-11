import { Hono } from 'hono';
import { appUrl, withBase } from './config';

const app = new Hono();

app.get('/next', async (c) => c.redirect(c.req.query('next'), 302));

app.get('/based', async (c) => c.redirect(withBase(c.req.query('next')), 302));

app.get('/moved', async (c) => {
  const url = new URL(`${appUrl()}/api/limits`);
  url.host = c.req.query('host');
  return fetch(url);
});

export default app;
