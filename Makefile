VERSION ?= v0.2.0
LDFLAGS := -s -w -X github.com/Jiarui05/credmap/internal/cli.Version=$(VERSION)
INSTALL_DIR ?= $(HOME)/.local/bin

.PHONY: build install test tidy clean

build:
	go build -ldflags "$(LDFLAGS)" -o bin/credmap ./cmd/credmap

install: build
	mkdir -p $(INSTALL_DIR)
	install -m 0755 bin/credmap $(INSTALL_DIR)/credmap

test:
	go test -v -race ./...

tidy:
	go mod tidy

clean:
	rm -rf bin coverage.out
