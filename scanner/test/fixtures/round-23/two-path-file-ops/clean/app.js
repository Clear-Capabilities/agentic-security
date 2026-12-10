const fs = require('fs');
const fse = require('fs-extra');
const express = require('express');
const app = express();
app.use(express.json());

app.post('/themes', async (req, res) => {
  fs.copyFileSync('/tmp/upload', '/srv/themes/default');
  fs.renameSync('/srv/themes/default', '/srv/themes/current');
  await fse.outputFile('/srv/themes/note.txt', req.body.text);
  res.end();
});
