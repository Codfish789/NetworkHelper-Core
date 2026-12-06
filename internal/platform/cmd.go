package platform

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

const defaultMaxOutputBytes = 256 * 1024

// RunCommand executes a command with hidden console window (on Windows), bounded WaitDelay, and bounded output capture.
func RunCommand(ctx context.Context, name string, args ...string) (string, error) {
	return RunCommandWithStdin(ctx, "", name, args...)
}

// RunCommandWithStdin executes a command with optional stdin input, hidden window on Windows, and bounded output.
func RunCommandWithStdin(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	configureHiddenProcess(cmd)
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	var out limitedBuffer
	out.limit = defaultMaxOutputBytes
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.buf.String(), err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.limit {
		rem := l.limit - l.buf.Len()
		if len(p) > rem {
			_, _ = l.buf.Write(p[:rem])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

// ErrUnsupportedIPC indicates IPC transport is unsupported on this OS.
var ErrUnsupportedIPC = errors.New("IPC transport unsupported on this platform")
