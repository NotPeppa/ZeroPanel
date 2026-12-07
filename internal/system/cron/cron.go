package cron

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/system"
)

const (
	beginMarker = "# === BEGIN ZEROPANEL MANAGED BLOCK ==="
	endMarker   = "# === END ZEROPANEL MANAGED BLOCK ==="
)

func NewBackend(family string) system.CronBackend {
	if family == "alpine" {
		return &alpineCronBackend{crontabPath: "/etc/crontabs/root"}
	}
	return &cronDBackend{filePath: "/etc/cron.d/zeropanel"}
}

func NewBackendAtPath(family, customPath string) system.CronBackend {
	if family == "alpine" {
		return &alpineCronBackend{crontabPath: customPath}
	}
	return &cronDBackend{filePath: customPath}
}

type cronDBackend struct {
	filePath string
}

func (c *cronDBackend) Sync(entries []system.CronEntry) error {
	if err := os.MkdirAll(filepath.Dir(c.filePath), 0o755); err != nil {
		return err
	}
	var b bytes.Buffer
	b.WriteString("# managed by zeropanel - do not edit manually\n")
	b.WriteString("SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "%s root %s\n", e.Schedule, e.Command)
	}
	tmp := c.filePath + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, c.filePath)
}

type alpineCronBackend struct {
	crontabPath string
}

func (c *alpineCronBackend) Sync(entries []system.CronEntry) error {
	if err := os.MkdirAll(filepath.Dir(c.crontabPath), 0o755); err != nil {
		return err
	}
	existingBytes, _ := os.ReadFile(c.crontabPath)
	updated := ReplaceManagedBlock(string(existingBytes), entries)
	tmp := c.crontabPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(updated), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.crontabPath)
}

func ReplaceManagedBlock(existing string, entries []system.CronEntry) string {
	var cleanLines []string
	inBlock := false
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == beginMarker {
			inBlock = true
			continue
		}
		if trimmed == endMarker {
			inBlock = false
			continue
		}
		if !inBlock {
			cleanLines = append(cleanLines, line)
		}
	}
	base := strings.TrimRight(strings.Join(cleanLines, "\n"), "\n")
	var b bytes.Buffer
	if base != "" {
		b.WriteString(base)
		b.WriteString("\n")
	}
	if len(entries) > 0 {
		b.WriteString(beginMarker + "\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "%s %s\n", e.Schedule, e.Command)
		}
		b.WriteString(endMarker + "\n")
	}
	return b.String()
}
