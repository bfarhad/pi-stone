// Package extension carries pi-stone-ext (index.ts) inside the agent binary, so an agent update also brings the
// pi tools that match it, without a new pi bundle.
package extension

import _ "embed"

//go:embed index.ts
var Source []byte
