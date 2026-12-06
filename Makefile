# go test -count=1 disables the test cache so that all tests are run every time.

all: fmt test integration selfintegration examples

test:
	go test -count=1 -race ./...

lint:
	staticcheck ./...

fmt:
	gofmt -w .

integration:
	go test -count=1 -race -v -tags=integration ./tests/python...

selfintegration:
	go test -count=1 -race -v -tags=integration ./tests/go...

# An independent client implementation (asyncua) against a server built from
# this checkout. Needs python3 with venv; see tests/interop/asyncua/README.md.
interop:
	tests/interop/asyncua/run.sh

# Search for inputs the decoders mishandle. The seeds run as part of `make
# test`; this looks further. FUZZTIME is per target.
FUZZTIME ?= 30s
fuzz:
	go test -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime $(FUZZTIME) ./uacp
	go test -run '^$$' -fuzz '^FuzzDecodeHeaders$$' -fuzztime $(FUZZTIME) ./uasc

examples:
	go build -o build/ ./examples/...

test-race:
	go test -count=1 -race ./...
	go test -count=1 -race -v -tags=integration ./tests/python...
	go test -count=1 -race -v -tags=integration ./tests/go...

install-py-opcua:
	pip3 install opcua

gen:
	which stringer || go install golang.org/x/tools/cmd/stringer@latest
	find . -name '*_gen.go' -delete
	go generate ./...

release:
	GITHUB_TOKEN=$$(security find-generic-password -gs GITHUB_TOKEN -w) goreleaser --clean

.PHONY: all examples fuzz gen integration interop test release
