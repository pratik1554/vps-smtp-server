package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/pratik1554/vps-smtp-server/admin-api/internal/agentapi"
)

// queueIDRE matches the queue identifiers Postfix generates. Validating them
// keeps a caller from smuggling arguments into postsuper.
var queueIDRE = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

func (a *Agent) postfixStatus(ctx context.Context) error {
	if out, err := exec.CommandContext(ctx, "postfix", "status").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *Agent) reloadPostfix(ctx context.Context) error {
	if out, err := exec.CommandContext(ctx, "postfix", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("postfix reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *Agent) reloadDovecot(ctx context.Context) error {
	if out, err := exec.CommandContext(ctx, "doveadm", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("doveadm reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// queue returns the mail queue as reported by "postqueue -j", which emits one
// JSON object per line.
func (a *Agent) queue(ctx context.Context) ([]agentapi.QueueEntry, error) {
	out, err := exec.CommandContext(ctx, "postqueue", "-j").Output()
	if err != nil {
		return nil, fmt.Errorf("postqueue -j: %w", err)
	}
	var entries []agentapi.QueueEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e agentapi.QueueEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			a.log.Warn("cannot parse queue entry", "err", err)
			continue
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func (a *Agent) deleteQueue(ctx context.Context, id string) error {
	if !queueIDRE.MatchString(id) {
		return fmt.Errorf("invalid queue id %q", id)
	}
	if out, err := exec.CommandContext(ctx, "postsuper", "-d", id).CombinedOutput(); err != nil {
		return fmt.Errorf("postsuper -d: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *Agent) flushQueue(ctx context.Context) error {
	if out, err := exec.CommandContext(ctx, "postqueue", "-f").CombinedOutput(); err != nil {
		return fmt.Errorf("postqueue -f: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tailFile returns the last lines of a file, reading at most the final four
// megabytes so that a large log cannot be pulled into memory.
func tailFile(path string, lines int) ([]string, error) {
	const maxBytes = 4 << 20

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := info.Size() - maxBytes
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}

	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if offset > 0 && len(all) > 0 {
		// The first line is probably a fragment left by the seek.
		all = all[1:]
	}
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return all, nil
}
