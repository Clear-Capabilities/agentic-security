const express = require('express');
const app = express();
app.use(express.json());

app.post('/links', (req, res) => {
  const rows = [];
  let count = 0;
  req.body.items.forEach((item) => { const seen = []; seen.push(item.url); rows.push('<li>row</li>'); count += 1; });
  res.send(rows.join('') + '<p>' + count + '</p>');
});
