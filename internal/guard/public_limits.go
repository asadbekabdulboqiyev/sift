package guard

const (
	// Public safety caps for open-core external targets.
	maxPublicUsers           = 50
	maxPublicRPS             = 100
	maxPublicDurationSeconds = 60
)

// PublicMaxUsers returns the open-core public-target max concurrent users cap.
func PublicMaxUsers() int { return maxPublicUsers }

// PublicMaxRPS returns the open-core public-target max RPS cap.
func PublicMaxRPS() int { return maxPublicRPS }

// PublicMaxDurationSeconds returns the open-core public-target max duration cap.
func PublicMaxDurationSeconds() int { return maxPublicDurationSeconds }
