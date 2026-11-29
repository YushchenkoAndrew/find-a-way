package firewall

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"faw/internal/priv"
)

func TestParseSpec(t *testing.T) {
	tests := []struct {
		in      string
		want    []Port
		wantErr bool
	}{
		{"8080", []Port{{TCP, 8080}}, false},
		{"8080/udp", []Port{{UDP, 8080}}, false},
		{"udp 5353", []Port{{UDP, 5353}}, false},
		{"tcp:22", []Port{{TCP, 22}}, false},
		{"8080/both", []Port{{TCP, 8080}, {UDP, 8080}}, false},
		{"80, 443/tcp, 5353/udp", []Port{{TCP, 80}, {TCP, 443}, {UDP, 5353}}, false},
		{"80,80", []Port{{TCP, 80}}, false}, // de-duplicated
		{"  9001  ", []Port{{TCP, 9001}}, false},
		{"", nil, true},
		{"0", nil, true},
		{"65536", nil, true},
		{"abc", nil, true},
		{"80/icmp", nil, true},
		{"80 443", nil, true},
		{"1 2 3", nil, true},
	}
	for _, tc := range tests {
		got, err := ParseSpec(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseSpec(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseSpec(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

const iptablesS = `-N nixos-fw
-A nixos-fw -i lo -j nixos-fw-accept
-A nixos-fw -m conntrack --ctstate RELATED,ESTABLISHED -j nixos-fw-accept
-A nixos-fw -p tcp -m tcp --dport 53317 -j nixos-fw-accept
-A nixos-fw -p udp -m udp --dport 53317 -j nixos-fw-accept
-A nixos-fw -p tcp -m multiport --dports 80,443,8000:8010 -j nixos-fw-accept
-A nixos-fw -p udp -m udp --sport 53 -j nixos-fw-accept
-A nixos-fw -p tcp -m tcp --dport 2222 -j nixos-fw-refuse
-A nixos-fw -p tcp -m tcp --dport 3333 -j DROP
-A nixos-fw -p icmp -m icmp --icmp-type 8 -j nixos-fw-accept
-A nixos-fw -j nixos-fw-log-refuse
`

const iptablesL = `Chain nixos-fw (1 references)
target     prot opt source               destination
nixos-fw-accept  all  --  0.0.0.0/0            0.0.0.0/0
nixos-fw-accept  tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:1701
nixos-fw-accept  tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpts:9000:9002
nixos-fw-accept  udp  --  0.0.0.0/0            0.0.0.0/0            udp dpt:6969
nixos-fw-log-refuse  all  --  0.0.0.0/0        0.0.0.0/0
`

const nft = `table inet nixos-fw {
	chain input-allow {
		tcp dport 22 accept comment "ssh"
		tcp dport { 11434, 8080 } accept
		udp dport 5353-5355 accept
		icmp type echo-request accept
	}
	chain input {
		tcp dport 9999 drop
	}
}
`

func TestParseRules(t *testing.T) {
	tests := []struct {
		name string
		out  string
		open []Port
		shut []Port
	}{
		{
			"iptables -S", iptablesS,
			[]Port{{TCP, 53317}, {UDP, 53317}, {TCP, 80}, {TCP, 443}, {TCP, 8005}, {TCP, 8010}},
			[]Port{{UDP, 80}, {TCP, 2222}, {TCP, 3333}, {UDP, 53}, {TCP, 8011}, {TCP, 53}},
		},
		{
			"iptables -L -n", iptablesL,
			[]Port{{TCP, 1701}, {TCP, 9000}, {TCP, 9002}, {UDP, 6969}},
			[]Port{{TCP, 9003}, {UDP, 1701}, {TCP, 6969}},
		},
		{
			"nft", nft,
			[]Port{{TCP, 22}, {TCP, 11434}, {TCP, 8080}, {UDP, 5353}, {UDP, 5355}},
			[]Port{{UDP, 22}, {TCP, 9999}, {UDP, 5356}, {TCP, 5353}},
		},
		{"empty", "", nil, []Port{{TCP, 22}}},
		{"garbage", "hello world\n42\n", nil, []Port{{TCP, 42}}},
	}
	for _, tc := range tests {
		r := ParseRules(tc.out)
		for _, p := range tc.open {
			if !r.Has(p) {
				t.Errorf("%s: expected %v to be open (ranges: %+v)", tc.name, p, r.Ranges)
			}
		}
		for _, p := range tc.shut {
			if r.Has(p) {
				t.Errorf("%s: expected %v to be closed (ranges: %+v)", tc.name, p, r.Ranges)
			}
		}
	}
}

func TestClientCommands(t *testing.T) {
	var calls [][]string
	run := func(_ context.Context, _, name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		return "", nil
	}
	c := New("nixos-firewall-tool", &priv.Sudo{Enabled: true, Run: run})

	if err := c.Open(Port{TCP, 53317}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Show(); err != nil {
		t.Fatal(err)
	}
	if err := c.Reset(); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"sudo", "-n", "nixos-firewall-tool", "open", "tcp", "53317"},
		{"sudo", "-n", "nixos-firewall-tool", "show"},
		{"sudo", "-n", "nixos-firewall-tool", "reset"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Errorf("calls = %v\nwant    %v", calls, want)
	}

	// Invalid ports never reach the tool.
	calls = nil
	if err := c.Open(Port{"icmp", 1}); err == nil || len(calls) != 0 {
		t.Errorf("invalid port should be rejected before running anything")
	}
}

func TestPresetValidate(t *testing.T) {
	ok := Preset{Name: "x", Ports: []Port{{TCP, 80}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid preset rejected: %v", err)
	}
	for name, bad := range map[string]Preset{
		"no name":   {Ports: []Port{{TCP, 80}}},
		"no ports":  {Name: "x"},
		"bad port":  {Name: "x", Ports: []Port{{TCP, 70000}}},
		"bad proto": {Name: "x", Ports: []Port{{"sctp", 1}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: should be rejected", name)
		}
	}
}

// fakeFW is a firewall with NixOS-config ports and runtime ports.
type fakeFW struct {
	config   []string // "tcp 22"
	runtime  []string
	calls    []string
	failOpen map[string]bool
}

func (f *fakeFW) run(_ context.Context, _, name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if name == "sudo" {
		args = args[2:] // sudo -n tool ...
	} else {
		args = args[0:]
	}
	switch args[0] {
	case "show":
		var b strings.Builder
		for _, p := range append(append([]string{}, f.config...), f.runtime...) {
			x := strings.Fields(p)
			fmt.Fprintf(&b, "-A nixos-fw -p %s -m %s --dport %s -j nixos-fw-accept\n", x[0], x[0], x[1])
		}
		return b.String(), nil
	case "reset":
		f.runtime = nil
	case "open":
		k := args[1] + " " + args[2]
		if f.failOpen[k] {
			return "boom", errors.New("exit 1")
		}
		f.runtime = append(f.runtime, k)
	}
	return "", nil
}

func (f *fakeFW) client() *Client {
	return New("tool", &priv.Sudo{Enabled: false, Run: f.run})
}

func TestCloseKeepsOtherRuntimePorts(t *testing.T) {
	f := &fakeFW{config: []string{"tcp 22"}, runtime: []string{"tcp 53317", "udp 53317", "tcp 1701"}}
	res, err := f.client().Close([]Port{{TCP, 53317}, {UDP, 53317}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.runtime, []string{"tcp 1701"}) {
		t.Fatalf("runtime ports after close: %v", f.runtime)
	}
	if len(res.Closed) != 2 || len(res.Stuck) != 0 || !reflect.DeepEqual(res.Reopened, []Port{{TCP, 1701}}) {
		t.Fatalf("%+v", res)
	}
	// the config port must never be passed to `open`
	for _, c := range f.calls {
		if strings.Contains(c, "open tcp 22") {
			t.Fatalf("re-opened a config port: %v", f.calls)
		}
	}
}

func TestCloseNoopWhenAlreadyClosed(t *testing.T) {
	f := &fakeFW{runtime: []string{"tcp 1701"}}
	res, err := f.client().Close([]Port{{TCP, 9}})
	if err != nil || len(res.Idle) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, c := range f.calls {
		if c == "reset" {
			t.Fatal("must not reset when there is nothing to close")
		}
	}
}

func TestCloseReportsConfigPortsAsStuck(t *testing.T) {
	f := &fakeFW{config: []string{"tcp 22"}}
	res, err := f.client().Close([]Port{{TCP, 22}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Stuck, []Port{{TCP, 22}}) || len(res.Closed) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestCloseReportsReopenFailures(t *testing.T) {
	f := &fakeFW{runtime: []string{"tcp 1", "tcp 2"}, failOpen: map[string]bool{"tcp 2": true}}
	res, err := f.client().Close([]Port{{TCP, 1}})
	if err == nil || !strings.Contains(err.Error(), "2/tcp") {
		t.Fatalf("want an error naming 2/tcp, got %v", err)
	}
	if len(res.Closed) != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestCloseAuthErrorBeforeAnyChange(t *testing.T) {
	var calls []string
	run := func(_ context.Context, _, name string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return "sudo: a password is required", errors.New("exit 1")
	}
	c := New("tool", &priv.Sudo{Enabled: true, Run: run})
	if _, err := c.Close([]Port{{TCP, 1}}); !errors.Is(err, priv.ErrAuth) {
		t.Fatalf("want ErrAuth, got %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("nothing but the first show may run: %v", calls)
	}
}
