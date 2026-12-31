# Build the Blood port of giddy into build/.
#
# The OUI registry is loaded at runtime (Blood has no file embedding), so it
# is copied next to the binary. On macOS the binary gets an ad-hoc signature
# with a stable identifier: reading the ARP table through sysctl needs it.

BLOOD ?= blood
OUT   := build
BIN   := $(OUT)/giddy

# `make install` puts the binary in $(BINDIR) and the OUI registry in
# $(DATADIR). giddy finds the registry at ../share/giddy/ from its binary and
# at ~/.local/share/giddy/, so the defaults work, as do a different PREFIX
# (e.g. PREFIX=/usr/local) or BINDIR (e.g. BINDIR=~/bin). A DATADIR anywhere
# else needs GIDDY_OUI set to the file.
PREFIX  ?= $(HOME)/.local
BINDIR  ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share/giddy

.PHONY: all build test check lint clean install uninstall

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

install: build
	install -d $(BINDIR) $(DATADIR)
	install -m 755 $(BIN) $(BINDIR)/giddy
	install -m 644 $(OUT)/oui.tsv.gz $(DATADIR)/oui.tsv.gz
ifeq ($(shell uname -s),Darwin)
	codesign --force --sign - -i io.github.mikemadden42.giddy $(BINDIR)/giddy
endif

uninstall:
	rm -f $(BINDIR)/giddy $(DATADIR)/oui.tsv.gz
	-rmdir $(DATADIR) 2>/dev/null

clean:
	rm -rf $(OUT)
