package guard

// Public external target safety caps (open-core).
// These are compile-time constants and intentionally not configurable.
const (
	maxPublicUsers           = 50
	maxPublicRPS             = 100
	maxPublicDurationSeconds = 60
)

func PublicMaxUsers() int           { return maxPublicUsers }
func PublicMaxRPS() int             { return maxPublicRPS }
func PublicMaxDurationSeconds() int { return maxPublicDurationSeconds }
