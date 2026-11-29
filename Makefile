.PHONY: build test vet demo e2e install

build:
	go build -o faw .

test:
	go test ./...

vet:
	go vet ./...

# Try the UI against fake nixos-firewall-tool / wgnord / resolvconf / sudo
# (nothing real is touched; the sudo password is "secret").
demo:
	@d=$$(mktemp -d); mkdir -p $$d/net $$d/bin $$d/cfg $$d/state; \
	ln -s $(CURDIR)/testdata/fake-resolvconf $$d/bin/resolvconf; \
	ln -s $(CURDIR)/testdata/fake-sudo $$d/bin/sudo; \
	PATH=$$d/bin:$$PATH FAW_SYS_NET_DIR=$$d/net XDG_CONFIG_HOME=$$d/cfg XDG_STATE_HOME=$$d/state \
	FAKE_FW_STATE=$$d/fw FAKE_RESOLV=$$d/resolv FAKE_WG_LOG=$$d/log FAKE_SUDO_TICKET=$$d/ticket \
	  go run . -tool ./testdata/fake-nixos-firewall-tool -wgnord ./testdata/fake-wgnord; \
	rm -rf $$d

# Drives the real binary in a pty (needs root + setpriv).
e2e:
	go build -o /tmp/faw .
	python3 testdata/e2e.py | grep -E '^(PASS|FAIL|RESULT)'

install:
	go build -o $(HOME)/.local/bin/faw .
	ln -sf faw $(HOME)/.local/bin/find-a-way
	ln -sf faw $(HOME)/.local/bin/fw
