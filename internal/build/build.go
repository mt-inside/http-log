package build

import "runtime/debug"

const Name = "http-log"

// Version is set with -ldflags by the Justfile. If it isn't (eg `go install`), it's filled from the module version Go embeds, which for a build in a git checkout is a pseudo-version
var Version string

// CommitTime is when the source was committed, if Go embedded VCS info. Go doesn't record build time, for reproducibility
var CommitTime string

func init() {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	if Version == "" && bi.Main.Version != "(devel)" {
		Version = bi.Main.Version
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.time" {
			CommitTime = s.Value
		}
	}
}

func NameAndVersion() string {
	return Name + " " + Version
}
