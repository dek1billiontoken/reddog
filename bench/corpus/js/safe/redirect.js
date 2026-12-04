const express = require("express");
const app = express();
const DESTINATIONS = { home: "/", account: "/account" };

app.get("/login/done", (req, res) => {
  const next = DESTINATIONS[req.query.next] || "/";
  res.redirect(next);
});
