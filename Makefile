# The local UI and the headless CLI are built from the same Go module.
export GOWORK := off
export CGO_ENABLED := 1

GO ?= go
TAGS ?= minirehs_regions
GO_BUILD := $(GO) build -mod=readonly -trimpath -tags $(TAGS) -ldflags="-s -w"
EXE := $(shell $(GO) env GOEXE)

.PHONY: build cap frontend edge test

build: frontend
	$(GO_BUILD) -o bin/firebreak-community$(EXE) ./cmd/firebreak-community
	$(MAKE) cap

cap:
	CGO_ENABLED=1 $(GO) build -mod=readonly -trimpath -ldflags="-s -w" -o bin/firebreak-cap$(EXE) ./cmd/firebreak-cap

frontend:
	$(GO) generate ./firebreak-frontend

edge:
	$(GO_BUILD) -o bin/firebreak$(EXE) ./cmd/firebreak

test: frontend
	$(GO) test -mod=readonly -tags $(TAGS) ./...
