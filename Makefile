UNAME_S := $(shell uname -s)
CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Werror -Wpedantic -fPIC -std=c99

ifeq ($(UNAME_S),Darwin)
    PAM_LIB     := pam_smartcard.so
    PAM_LDFLAGS := -bundle -undefined dynamic_lookup
else
    PAM_LIB     := pam_smartcard.so
    PAM_LDFLAGS := -shared -lpam
endif

.PHONY: build build-pam build-go test test-pure vet clean

build: build-pam build-go

build-pam:
	$(CC) $(CFLAGS) $(PAM_LDFLAGS) -o $(PAM_LIB) pam/pam_smartcard.c

build-go:
	go build -o pam-smartcardd ./cmd/pam-smartcardd
	go build -o pam-smartcard ./cmd/pam-smartcard

test-pure:
	CGO_ENABLED=0 go test -v -count=1 ./ipc ./config ./auth ./daemon

test:
	CGO_ENABLED=0 go test -v -count=1 ./ipc ./config ./auth ./daemon
	CGO_ENABLED=1 go test -v -race -count=1 ./...

vet:
	go vet ./...
	CGO_ENABLED=0 GOOS=darwin go vet ./...

clean:
	rm -f pam_smartcard.so pam_smartcard.dylib pam-smartcardd pam-smartcard coverage.out
