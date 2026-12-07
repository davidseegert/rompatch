BINARY_NAME := rompatch
MODULE := ./cmd/rompatch
BUILD_DIR := bin

.PHONY: all build test clean cross-compile fmt vet help

all: test build

build:
	CGO_ENABLED=0 go build -o $(BINARY_NAME) $(MODULE)

test:
	go test -v ./...

fmt:
	go fmt ./...

vet:
	go vet ./...

wasm:
	mkdir -p $(BUILD_DIR)
	GOOS=js GOARCH=wasm go build -o $(BUILD_DIR)/$(BINARY_NAME).wasm ./cmd/wasm

cross-compile:
	mkdir -p $(BUILD_DIR)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 $(MODULE)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 $(MODULE)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 $(MODULE)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 $(MODULE)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe $(MODULE)

clean:
	rm -f $(BINARY_NAME)
	rm -rf $(BUILD_DIR)

help:
	@echo "Available targets:"
	@echo "  build         - Build native static binary"
	@echo "  test          - Run all unit and integration tests"
	@echo "  fmt           - Format source code"
	@echo "  vet           - Run go vet"
	@echo "  wasm          - Build WebAssembly module (bin/rompatch.wasm)"
	@echo "  cross-compile - Build binaries for macOS, Linux, and Windows"
	@echo "  clean         - Remove build artifacts"
	@echo "  help          - Show this help message"
