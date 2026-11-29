package priv

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type recorder struct {
	calls [][]string
	stdin []string
	out   string
	err   error
}

func (r *recorder) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	r.stdin = append(r.stdin, stdin)
	return r.out, r.err
}

func TestExecWrapsWithSudo(t *testing.T) {
	rec := &recorder{}
	s := &Sudo{Enabled: true, Run: rec.run}
	if _, err := s.Exec(time.Second, "in", "wgnord", "c", "de"); err != nil {
		t.Fatal(err)
	}
	want := []string{"sudo", "-n", "wgnord", "c", "de"}
	if !reflect.DeepEqual(rec.calls[0], want) || rec.stdin[0] != "in" {
		t.Errorf("call = %v stdin %q", rec.calls[0], rec.stdin[0])
	}

	rec = &recorder{}
	s = &Sudo{Enabled: false, Run: rec.run}
	_, _ = s.Exec(time.Second, "", "wgnord", "d")
	if !reflect.DeepEqual(rec.calls[0], []string{"wgnord", "d"}) {
		t.Errorf("no-sudo call = %v", rec.calls[0])
	}
}

func TestExecErrors(t *testing.T) {
	rec := &recorder{out: "sudo: a password is required\n", err: errors.New("exit status 1")}
	s := &Sudo{Enabled: true, Run: rec.run}
	if _, err := s.Exec(time.Second, "", "x"); !errors.Is(err, ErrAuth) {
		t.Errorf("want ErrAuth, got %v", err)
	}
	s.Enabled = false
	if _, err := s.Exec(time.Second, "", "x"); err == nil || errors.Is(err, ErrAuth) {
		t.Errorf("without sudo this is a plain error, got %v", err)
	}

	rec = &recorder{out: "\nBoom: failed\nmore\n", err: errors.New("exit status 2")}
	s = &Sudo{Run: rec.run}
	if _, err := s.Exec(time.Second, "", "x"); err == nil || err.Error() != "Boom: failed" {
		t.Errorf("want first output line, got %v", err)
	}
}

func TestAuthenticate(t *testing.T) {
	rec := &recorder{}
	s := &Sudo{Enabled: true, Run: rec.run}
	if err := s.Authenticate("hunter2"); err != nil {
		t.Fatal(err)
	}
	if rec.stdin[0] != "hunter2\n" || !reflect.DeepEqual(rec.calls[0], []string{"sudo", "-S", "-p", "", "-v"}) {
		t.Errorf("call %v stdin %q", rec.calls[0], rec.stdin[0])
	}

	rec = &recorder{out: "sudo: 1 incorrect password attempt\n", err: errors.New("exit status 1")}
	s = &Sudo{Enabled: true, Run: rec.run}
	if err := s.Authenticate("nope"); !errors.Is(err, ErrBadPassword) {
		t.Errorf("want ErrBadPassword, got %v", err)
	}

	rec = &recorder{}
	s = &Sudo{Enabled: false, Run: rec.run}
	if err := s.Authenticate("x"); err != nil || len(rec.calls) != 0 {
		t.Error("Authenticate without sudo must be a no-op")
	}
}

func TestDisplayAndOnExec(t *testing.T) {
	if got := Display(true, "", "nixos-firewall-tool", []string{"open", "tcp", "53317"}); got != "sudo nixos-firewall-tool open tcp 53317" {
		t.Errorf("got %q", got)
	}
	if got := Display(false, "", "wgnord", []string{"c", "United States"}); got != "wgnord c 'United States'" {
		t.Errorf("got %q", got)
	}
	got := Display(true, "nameserver 1.1.1.1\n", "resolvconf", []string{"-a", "wgnord", "-m", "0", "-x"})
	if got != "echo 'nameserver 1.1.1.1' | sudo resolvconf -a wgnord -m 0 -x" {
		t.Errorf("got %q", got)
	}
	if got := Display(false, "", "x", []string{"it's"}); got != `x 'it'\''s'` {
		t.Errorf("quote escaping: %q", got)
	}

	var seen []string
	rec := &recorder{}
	s := &Sudo{Enabled: true, Run: rec.run, OnExec: func(c string) { seen = append(seen, c) }}
	_, _ = s.Exec(time.Second, "", "wgnord", "d")
	_ = s.Authenticate("hunter2")
	if !reflect.DeepEqual(seen, []string{"sudo wgnord d"}) {
		t.Errorf("OnExec saw %v (must not include Authenticate)", seen)
	}
}
