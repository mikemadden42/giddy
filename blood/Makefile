# Build the Blood port of giddy into build/.
#
# The OUI registry is loaded at runtime (Blood has no file embedding), so it
# is copied next to the binary. On macOS the binary gets an ad-hoc signature
# with a stable identifier: reading the ARP table through sysctl needs it.

BLOOD ?= blood
OUT   := build
BIN   := $(OUT)/giddy

.PHONY: all build test check lint clean

all: build

build:
	@mkdir -p $(OUT)
	$(BLOOD) build -o $(BIN)
	cp ../data/oui.tsv.gz $(OUT)/oui.tsv.gz
ifeq ($(shell uname -s),Darwin)
	codesign --force --sign - -i io.github.mikemadden42.giddy $(BIN)
endif

test:
	$(BLOOD) test

check:
	$(BLOOD) check

lint:
	$(BLOOD) lint

clean:
	rm -rf $(OUT)
