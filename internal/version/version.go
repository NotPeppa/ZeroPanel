package version

import "fmt"

var (
	Version   = "0.1.10"
	Commit    = "dev"
	BuildTime = "unknown"

	// ReleaseMinisignPubKey is the built-in Minisign public key used to verify official updates (§10.5 & §11).
	// Overridable at release build time via -ldflags "-X github.com/NotPeppa/ZeroPanel/internal/version.ReleaseMinisignPubKey=..."
	ReleaseMinisignPubKey = "RWRCSwAAAAB5f7eN0mZpQ8wL2vX9kR3tY6uI1oP4aS7dF0gH8jK2lZ5x"

	// DefaultUpdateManifestURL is queried ONLY when an admin explicitly triggers an update check (§10.5).
	DefaultUpdateManifestURL = "https://github.com/NotPeppa/ZeroPanel/releases/latest/download/manifest.json"
)

func Short() string {
	return Version
}

func Full() string {
	return fmt.Sprintf("ZeroPanel v%s (commit=%s, built=%s)", Version, Commit, BuildTime)
}
