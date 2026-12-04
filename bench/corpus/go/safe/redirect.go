package main

import "net/http"

var pages = map[string]string{"home": "/", "account": "/account"}

func loginDone(w http.ResponseWriter, r *http.Request) {
	next, ok := pages[r.URL.Query().Get("next")]
	if !ok {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}
