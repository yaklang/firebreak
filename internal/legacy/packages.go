// Package honeypots exposes the same portable fixtures as the development kit.
package honeypots

import "embed"

//go:embed all:status-preview all:service-atlas all:release-archive
var Files embed.FS
