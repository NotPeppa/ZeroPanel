package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	osexec "os/exec"
	"strings"
	"time"
)

const DefaultTimeout = 60 * time.Second

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

type Runner struct {
	Logger *slog.Logger
}

func NewRunner(logger *slog.Logger) *Runner {
	return &Runner{Logger: logger}
}

// Run executes binary with explicit argument array (never via a shell) and enforces LANG=C.
func (r *Runner) Run(ctx context.Context, timeout time.Duration, bin string, args ...string) (*Result, error) {
	return r.RunStream(ctx, timeout, nil, bin, args...)
}

func (r *Runner) RunStream(ctx context.Context, timeout time.Duration, streamOut io.Writer, bin string, args ...string) (*Result, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, errors.New("binary name cannot be empty")
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := osexec.CommandContext(ctx, bin, args...)

	// Preserve clean base environment with deterministic C locale (§8.1).
	env := make([]string, 0, 8)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "LANG=") || strings.HasPrefix(kv, "LC_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "LANG=C", "LC_ALL=C")
	cmd.Env = env

	var stdoutBuf, stderrBuf bytes.Buffer
	if streamOut != nil {
		cmd.Stdout = io.MultiWriter(&stdoutBuf, streamOut)
		cmd.Stderr = io.MultiWriter(&stderrBuf, streamOut)
	} else {
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
	}

	err := cmd.Run()
	dur := time.Since(start)
	exitCode := 0
	if err != nil {
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	res := &Result{
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
		ExitCode: exitCode,
		Duration: dur,
	}

	if r != nil && r.Logger != nil {
		r.Logger.Debug("system command finished",
			"bin", bin,
			"args", args,
			"exit_code", exitCode,
			"duration_ms", dur.Milliseconds(),
		)
	}

	if err != nil {
		errText := strings.TrimSpace(res.Stderr)
		if errText == "" {
			errText = strings.TrimSpace(res.Stdout)
		}
		return res, fmt.Errorf("exec %s %v failed (exit %d): %w (%s)", bin, args, exitCode, err, errText)
	}
	return res, nil
}
