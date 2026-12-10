const fs = require('fs');
const fse = require('fs-extra');
const path = require('path');
const express = require('express');
const app = express();
app.use(express.json());

app.post('/themes', async (req, res) => {
  fs.copyFileSync('/tmp/upload', path.join('/srv/themes', req.body.name));
  fs.renameSync(path.join('/srv/themes', req.body.from), '/srv/themes/current');
  await fse.copy('/tmp/upload', path.join('/srv/themes', req.body.target));
  res.end();
});
