const express = require("express");
const { execFile } = require("child_process");
const app = express();
const HOST = /^[a-z0-9.-]{1,253}$/i;

app.get("/ping", (req, res) => {
  const host = req.query.host;
  if (!HOST.test(host)) return res.sendStatus(400);
  execFile("ping", ["-c", "1", "--", host], (err, out) => res.type("text").send(out));
});
