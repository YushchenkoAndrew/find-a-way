// Package priv runs commands that need root, through `sudo -n`, and caches
// sudo credentials from a password typed into the UI.
package priv

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// ErrAuth means sudo needs a password before the command can run.
var ErrAuth = errors.New("sudo authentication required")

// ErrBadPassword is returned by Authenticate for a wrong password.
var ErrBadPassword = errors.New("incorrect password")

// RunFunc executes a command and returns its combined output. It exists so
// tests can replace real process execution.
type RunFunc func(ctx context.Context, stdin, name string, args ...string) (string, error)

// Sudo runs commands as root. With Enabled false (already root, or -no-sudo)
// commands run directly.
type Sudo struct {
	Enabled bool
	Run     RunFunc
	// OnExec, if set, is called with a display form of each command just
	// before it runs (never for Authenticate, so passwords can't leak).
	OnExec func(cmdline string)
}

func New(enabled bool) *Sudo { return &Sudo{Enabled: enabled, Run: defaultRun} }

func defaultRun(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Exec runs name with args (feeding stdin if non-empty). On failure the
// error is the command's first output line; ErrAuth if sudo wants a password.
func (s *Sudo) Exec(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if s.OnExec != nil {
		s.OnExec(Display(s.Enabled, stdin, name, args))
	}
	if s.Enabled {
		args = append([]string{"-n", name}, args...)
		name = "sudo"
	}
	out, err := s.Run(ctx, stdin, name, args...)
	if err == nil {
		return out, nil
	}
	if s.Enabled && NeedsAuth(out) {
		return out, ErrAuth
	}
	if ctx.Err() == context.DeadlineExceeded {
		return out, errors.New("timed out")
	}
	return out, errors.New(firstLine(out, err))
}

// Display renders a command the way you would type it in a shell, e.g.
// `echo 'nameserver 1.1.1.1' | sudo resolvconf -a wgnord -m 0 -x`.
func Display(sudo bool, stdin, name string, args []string) string {
	parts := []string{name}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	cmd := strings.Join(parts, " ")
	if sudo {
		cmd = "sudo " + cmd
	}
	if in := strings.TrimRight(stdin, "\n"); in != "" {
		cmd = "echo " + shellQuote(in) + " | " + cmd
	}
	return cmd
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@%+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Authenticate caches sudo credentials by feeding the password to
// `sudo -S -v`. It does nothing when sudo is not in use.
func (s *Sudo) Authenticate(password string) error {
	if !s.Enabled {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := s.Run(ctx, password+"\n", "sudo", "-S", "-p", "", "-v")
	if err == nil {
		return nil
	}
	low := strings.ToLower(out)
	if strings.Contains(low, "incorrect password") || strings.Contains(low, "sorry, try again") ||
		strings.Contains(low, "no password was provided") {
		return ErrBadPassword
	}
	return errors.New(firstLine(out, err))
}

// NeedsAuth reports whether sudo output says it wants a password.
func NeedsAuth(out string) bool {
	return strings.Contains(out, "a password is required") ||
		strings.Contains(out, "a terminal is required")
}

func firstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return err.Error()
}
