package webserver

import (
	"context"
	"io"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

type VersionOption struct {
	Value       string `json:"value"`            // e.g. "mainline", "stable", "module:1.24", "distro", "2.9.1"
	Label       string `json:"label"`            // Human-readable label
	Description string `json:"description"`      // Details shown in version selector
	Source      string `json:"source"`           // "vendor" | "module" | "github-release" | "distro"
	Recommended bool   `json:"recommended"`      // Default pre-selected choice
	Supported   bool   `json:"supported"`        // Whether selectable under current OS & repo_policy
	Reason      string `json:"reason,omitempty"` // Explanation if Supported == false
}

type EngineStatus struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Installed      bool            `json:"installed"`
	Version        string          `json:"version"`
	Running        bool            `json:"running"`
	VersionOptions []VersionOption `json:"version_options,omitempty"`
}

type Bundle struct {
	Engine  string            `json:"engine"`
	Files   map[string][]byte `json:"files"`
	RawJSON []byte            `json:"raw_json,omitempty"`
}

// WebServer abstracts Nginx and Caddy rendering, validation, versioned installation, and atomic apply/rollback (§8.3 & §9.2).
type WebServer interface {
	ID() string
	Name() string
	Detect() (EngineStatus, error)
	VersionOptions(repoPolicy string) []VersionOption
	Install(ctx context.Context, out io.Writer) error
	InstallVersion(ctx context.Context, version string, out io.Writer) error
	Render(sites []store.Site, certs map[int64]store.Certificate, acmeWebroot string) (*Bundle, error)
	Validate(b *Bundle) error
	Apply(b *Bundle) error
	Reload() error
}
