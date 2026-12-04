const express = require("express");
const app = express();

app.get("/preview", async (req, res) => {
  const url = req.query.url;
  const upstream = await fetch(url);
  res.type("text").send(await upstream.text());
});
