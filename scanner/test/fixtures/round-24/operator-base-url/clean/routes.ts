import { Hono } from 'hono';
import { appUrl, withBase, teamUrl } from './config';

const app = new Hono();

app.get('/team/:team', async (c) => {
  const team = c.req.param('team');
  const target = new URL(teamUrl(team));
  target.searchParams.set('error', 'expired');
  return c.redirect(target.toString(), 302);
});

app.get('/failed', async (c) => {
  const target = new URL(withBase('/signin'), appUrl());
  target.searchParams.set('error', c.req.query('code'));
  return c.redirect(target.toString(), 302);
});

app.get('/done', async (c) => c.redirect(withBase('/done'), 302));

export const limits = async (teamId: number) => {
  const url = new URL(`${appUrl()}/api/limits`);
  return fetch(url, { headers: { 'team-id': String(teamId) } });
};

export default app;
