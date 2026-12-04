package main

import (
	"io"
	"net/http"
)

var feeds = map[string]string{"news": "https://feeds.example.com/news.xml"}

func preview(w http.ResponseWriter, r *http.Request) {
	target, ok := feeds[r.URL.Query().Get("feed")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}
