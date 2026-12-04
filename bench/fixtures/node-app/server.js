const express = require("express");
const app = express();
const { exec } = require("child_process");

app.get("/run", (req, res) => {
  exec(req.query.cmd);
  res.send("ok");
});

app.get("/user", (req, res) => {
  db.query(req.query.id);
  res.send("ok");
});

app.get("/render", (req, res) => {
  res.send(req.query.name);
});

app.get("/safe", (req, res) => {
  const id = Number(req.query.id);
  db.query("SELECT * FROM users WHERE id = ?", [id]);
  res.send("ok");
});

module.exports = app;
