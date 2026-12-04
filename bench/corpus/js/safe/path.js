const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();

app.get("/files/:name", (req, res) => {
  const name = path.basename(req.params.name);
  fs.readFile(path.join(__dirname, "uploads", name), (err, data) => res.send(data));
});
