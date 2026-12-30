BINDIR ?= bin
DISTDIR ?= dist
PREFIX ?= /usr/local

# The version is the nearest git tag with its leading v stripped (v2.0.0 ->
# 2.0.0), plus the number of commits past it on anything else (2.0.0-3) and
# -dirty on an unclean tree. Releasing is therefore just tagging: there is no
# version number to edit here or in internal/version.go. git describe's -g<hash>
# is dropped because HASH below already reports the commit, and once is enough.
# Outside a git checkout there is nothing to derive, hence the fallback.
VERSION ?= $(shell git describe --tags --dirty 2>/dev/null | sed -E 's/^v//; s/-g[0-9a-f]+//')
ifeq ($(VERSION),)
VERSION := 0.0.0-dev
endif
HASH    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -X opensesame/internal.Version=$(VERSION) -X opensesame/internal.BuildHash=$(HASH)

# Platforms `make dist` cross-compiles for. A release ships the agents only:
# the client, and on Linux the gatekeeper, which is Linux-only in practice —
# everywhere else it builds against a logging stub that touches no firewall.
# The server is built from source where it is deployed (make server).
DIST_PLATFORMS ?= linux/amd64 linux/arm64 darwin/arm64

.PHONY: all build client server gatekeeper test vet clean install dist

all: build

build: client server gatekeeper

client:
	go build -ldflags "$(LDFLAGS)" -o $(BINDIR)/opensesame-client ./client

server:
	go build -ldflags "$(LDFLAGS)" -o $(BINDIR)/opensesame-server ./server

gatekeeper:
	go build -ldflags "$(LDFLAGS)" -o $(BINDIR)/opensesame-gatekeeper ./gatekeeper

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -rf $(BINDIR) $(DISTDIR)

# dist cross-compiles the agents for every platform in DIST_PLATFORMS and
# packages each as a tarball with a SHA256SUMS file, which the release workflow
# attaches to the release and the installer verifies. Archives rather than bare
# binaries so the executable bit survives the download.
dist:
	rm -rf $(DISTDIR)
	@for platform in $(DIST_PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; \
		name=opensesame-$(VERSION)-$$os-$$arch; \
		cmds="client gatekeeper"; \
		[ "$$os" = linux ] || cmds="client"; \
		for cmd in $$cmds; do \
			echo "  $$name/opensesame-$$cmd"; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath \
				-ldflags "-s -w $(LDFLAGS)" \
				-o $(DISTDIR)/$$name/opensesame-$$cmd ./$$cmd || exit 1; \
		done; \
		tar -czf $(DISTDIR)/$$name.tar.gz -C $(DISTDIR) $$name || exit 1; \
	done
	@cd $(DISTDIR) && shasum -a 256 *.tar.gz > SHA256SUMS
	@echo "$(DISTDIR): $(VERSION) ($(HASH))"

install: build
	install -d $(PREFIX)/bin
	install -m 0755 $(BINDIR)/opensesame-client $(PREFIX)/bin/opensesame-client
	install -m 0755 $(BINDIR)/opensesame-server $(PREFIX)/bin/opensesame-server
	install -m 0755 $(BINDIR)/opensesame-gatekeeper $(PREFIX)/bin/opensesame-gatekeeper
