BINARY := promptfence
VERSION := 0.1.0
GOFLAGS := -ldflags="-s -w"

.PHONY: build clean test run

build:
	go build $(GOFLAGS) -o $(BINARY) .

run: build
	./$(BINARY) serve

test:
	go test ./...

clean:
	rm -f $(BINARY)

install:
	go install $(GOFLAGS) .

# Cross-compilation
build-all:
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-linux-amd64 .
	GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -o $(BINARY)-linux-arm64 .
	GOOS=darwin GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-darwin-amd64 .
	GOOS=darwin GOARCH=arm64 go build $(GOFLAGS) -o $(BINARY)-darwin-arm64 .
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-windows-amd64.exe .
