const fs = require("fs");
const express = require("express");
const app = express();

app.get("/user", (req, res) => {
  const email = req.query.email;
  db.query("SELECT * FROM users WHERE email = '" + email + "'");
  res.send("ok");
});

app.get("/download", (req, res) => {
  const file = req.query.file;
  const data = fs.readFileSync("/var/data/" + file, "utf8");
  res.send(data);
});
