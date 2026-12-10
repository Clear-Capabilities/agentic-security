import express from 'express';

const router = express.Router();

router.post('/callback', async (req, res, next) => {
  const returnTo: string | undefined = req.body?.returnTo;
  if (returnTo) {
    return res.redirect(returnTo);
  }
  return next();
});

export default router;
