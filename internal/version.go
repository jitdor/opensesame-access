package internal

// Version and BuildHash identify the build. Every build that goes anywhere
// overrides them at link time — the Makefile derives both from git, so the
// release version lives in the tag and nowhere else:
//
//	go build -ldflags "-X opensesame/internal.Version=2.0.0 -X opensesame/internal.BuildHash=abc1234"
//
// These defaults are what a plain `go build` with no ldflags reports. They
// deliberately do not name a release: an unstamped binary should not claim to be
// one.
var (
	Version   = "dev"
	BuildHash = "none"
)
