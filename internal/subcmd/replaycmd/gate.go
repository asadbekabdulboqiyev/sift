package replaycmd

import (
	"flag"
	"io"
	"os"
	"strings"

	"github.com/asadbekabdulboqiyev/sift/internal/gate"
	"github.com/asadbekabdulboqiyev/sift/internal/version"
)

var (
	// replayGateConfig is rebound on every main() invocation so tests that run
	// the CLI repeatedly never inherit flags from the previous run.
	replayGateConfig gate.Config
)

// bindReplayGateFlags registers the shared authorization flags. Replay sets
// StrictAudit because a run that resends captured credentials must never be
// allowed when its decision cannot be recorded.
func bindReplayGateFlags(fs *flag.FlagSet) {
	replayGateConfig = gate.Config{StrictAudit: true}
	gate.AddFlags(fs, &replayGateConfig)
	fs.StringVar(&replayGateConfig.Ticket, "ticket", "", "(legacy) authorization ticket; external targets use domain ownership proof")
}

func currentReplayGateConfig() gate.Config {
	cfg := replayGateConfig
	cfg.StrictAudit = true
	if strings.TrimSpace(cfg.Ticket) == "" {
		cfg.Ticket = strings.TrimSpace(os.Getenv("SIFT_TICKET"))
	}
	return cfg
}

// replayGateHooks supplies this CLI's process seams to the shared gate. The
// functions are read at call time so the in-process test harness can swap them
// just as it does for the rest of main().
func replayGateHooks() gate.Hooks {
	return gate.Hooks{
		Exit: exitProcess,
		Fatal: func(err error) {
			fatalf("Authorization: %v", err)
		},
		Stderr:  func() io.Writer { return os.Stderr },
		Version: version.Full(),
	}
}
