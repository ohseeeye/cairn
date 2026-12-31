package main

import (
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

// Build-time metadata injected via -ldflags.
var (
	buildVersion = ""
	buildCommit  = ""
	buildDate    = ""
)

type versionInfo struct {
	Version   string
	Commit    string
	BuildDate string
	GoVersion string
}

func currentVersionInfo() versionInfo {
	info := versionInfo{
		Version:   strings.TrimSpace(buildVersion),
		Commit:    strings.TrimSpace(buildCommit),
		BuildDate: strings.TrimSpace(buildDate),
		GoVersion: runtime.Version(),
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if info.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			info.Version = bi.Main.Version
		}
		var vcsRev, vcsTime string
		var vcsDirty bool
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				vcsRev = s.Value
			case "vcs.time":
				vcsTime = s.Value
			case "vcs.modified":
				vcsDirty = s.Value == "true"
			}
		}
		if info.Commit == "" && vcsRev != "" {
			if len(vcsRev) > 12 {
				vcsRev = vcsRev[:12]
			}
			if vcsDirty {
				vcsRev += "-dirty"
			}
			info.Commit = vcsRev
		}
		if info.BuildDate == "" && vcsTime != "" {
			info.BuildDate = vcsTime
		}
	}
	if info.Version == "" {
		info.Version = "dev"
	}
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	return info
}

func runVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	v := currentVersionInfo()
	if v.BuildDate != "" {
		_, err := fmt.Fprintf(stdout, "cairn %s (commit %s, built %s, %s)\n", v.Version, v.Commit, v.BuildDate, v.GoVersion)
		return err
	}
	_, err := fmt.Fprintf(stdout, "cairn %s (commit %s, %s)\n", v.Version, v.Commit, v.GoVersion)
	return err
}
