// Package version carries build metadata, stamped at link time:
//
//	go build -ldflags "-X centralauth/internal/version.Version=v0.1.0 \
//	                   -X centralauth/internal/version.Commit=$(git rev-parse --short HEAD) \
//	                   -X centralauth/internal/version.BuildTime=$(date -u +%FT%TZ)"
package version

import "runtime"

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
	GoVersion string `json:"go_version"`
}

func Get() Info {
	return Info{Version: Version, Commit: Commit, BuildTime: BuildTime, GoVersion: runtime.Version()}
}
