BINARY := reconfire
PKG    := ./...

.PHONY: build run test lint tidy clean install fmt vet

build:
	go build -trimpath -ldflags "-s -w" -o bin/$(BINARY) .

run: build
	./bin/$(BINARY) -t $(TARGET)

test:
	go test -race -count=1 $(PKG)

lint:
	go vet $(PKG)
	gofmt -l . | tee /dev/stderr | xargs -I {} test -z "{}"

fmt:
	gofmt -w .

vet:
	go vet $(PKG)

tidy:
	go mod tidy

install: build
	install -m 0755 bin/$(BINARY) $(GOPATH)/bin/$(BINARY)

clean:
	rm -rf bin/
