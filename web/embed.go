// Package web holds the app's page (plain HTML, CSS and JavaScript),
// embedded into the binary with go:embed so nothing is loaded from disk
// or the internet at run time.
package web

import "embed"

// Files are the page's files. The test file is deliberately not embedded.
//
//go:embed index.html style.css app.js swipe.mjs
var Files embed.FS
