// Package version holds the lyntel release tag.
// Override at build time with:
//
//	go build -ldflags "-X github.com/lakshy-sharma/lyntel/internal/version.Version=v0.1.0"
package version

// Version is "dev" for local / CI builds without an explicit tag.
var Version = "dev"
