const express = require("express");
const app = express();
const FEEDS = { news: "https://feeds.example.com/news.xml", blog: "https://feeds.example.com/blog.xml" };

app.get("/preview", async (req, res) => {
  const target = FEEDS[req.query.feed];
  if (!target) return res.sendStatus(404);
  const upstream = await fetch(target);
  res.type("text").send(await upstream.text());
});
