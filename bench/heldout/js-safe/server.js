const fs = require("fs");
const path = require("path");
const express = require("express");
const app = express();
const ROOT = "/var/data";

app.get("/user", (req, res) => {
  const email = req.query.email;
  db.query("SELECT * FROM users WHERE email = ?", [email]);
  res.send("ok");
});

app.get("/download", (req, res) => {
  const file = path.basename(req.query.file);
  const data = fs.readFileSync(path.join(ROOT, file), "utf8");
  res.send(data);
});
