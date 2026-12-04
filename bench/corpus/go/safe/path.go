package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func files(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	data, err := os.ReadFile(filepath.Join("/srv/uploads", name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}
