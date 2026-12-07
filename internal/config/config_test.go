package config

import (
	"path/filepath"
	"testing"
)

func TestConfigDefaultSaveLoadAndSafeMode(t *testing.T) {
	cfg, err := Default()
	if err != nil {
		t.Fatalf("Default() error: %v", err)
	}
	if cfg.Server.Port != DefaultPort {
		t.Fatalf("expected default port %d, got %d", DefaultPort, cfg.Server.Port)
	}
	if len(cfg.Server.Entry) != DefaultEntryLen+1 || cfg.Server.Entry[0] != '/' {
		t.Fatalf("unexpected default entry %q", cfg.Server.Entry)
	}
	if cfg.EffectiveListen() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0, got %s", cfg.EffectiveListen())
	}

	cfg.Node.SafeMode = true
	if cfg.EffectiveListen() != "127.0.0.1" {
		t.Fatalf("expected safe_mode to force 127.0.0.1, got %s", cfg.EffectiveListen())
	}

	tmpPath := filepath.Join(t.TempDir(), "config.toml")
	if err := cfg.Save(tmpPath); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	loaded, err := Load(tmpPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if loaded.Server.Entry != cfg.Server.Entry || !loaded.Node.SafeMode {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}
}

func TestConfigRejectsInvalidEntry(t *testing.T) {
	cfg, _ := Default()
	cfg.Server.Entry = "/ab" // too short
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for short entry")
	}
}
