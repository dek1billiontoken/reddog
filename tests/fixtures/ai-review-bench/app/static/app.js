// TP: URL fragment written as HTML
function showMessage() {
  document.getElementById("msg").innerHTML = decodeURIComponent(location.hash.slice(1));
}

// FP: constant markup only
function showSpinner() {
  document.getElementById("msg").innerHTML = "<b>Loading…</b>";
}
