BINARY  := reconfire
PKG     := ./...
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build run test lint fmt tidy install clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .

run: build
	./bin/$(BINARY) -t $(TARGET)

test:
	go test -race -count=1 $(PKG)

lint:
	go vet $(PKG)
	test -z "$$(gofmt -l . | tee /dev/stderr)"

fmt:
	gofmt -w .

tidy:
	go mod tidy

install:
	go install -trimpath -ldflags "$(LDFLAGS)" .

clean:
	rm -rf bin/
