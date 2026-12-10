import express from 'express';
import { isRedirectAllowed } from './redirects.js';

const router = express.Router();

router.post('/callback', async (req, res, next) => {
  const returnTo: string | undefined = req.body?.returnTo;
  if (!isRedirectAllowed(returnTo)) {
    throw new Error('redirect target not allowed');
  }
  try {
    await finishLogin(req);
    if (returnTo) {
      return res.redirect(returnTo);
    }
    return next();
  } catch (error) {
    return next(error);
  }
});

export default router;
