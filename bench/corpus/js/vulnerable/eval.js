const express = require("express");
const app = express();
app.use(express.json());

app.post("/calc", (req, res) => {
  const expr = req.body.expr;
  res.json({ result: eval(expr) });
});
