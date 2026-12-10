const express = require('express');
const app = express();
app.use(express.json());

app.post('/links', (req, res) => {
  const rows = [];
  req.body.items.forEach((item) => { rows.push(`<a href="${item.url}">link</a>`); });
  res.send(rows.join(''));
});

app.post('/list', (req, res) => {
  let html = '';
  req.body.items.forEach((item) => { html += '<li>' + item.label + '</li>'; });
  res.send(html);
});
