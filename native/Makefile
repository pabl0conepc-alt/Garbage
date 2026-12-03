# Optional native helpers. Python is the reference implementation and every
# caller has a fallback: a missing toolchain skips only its own library.
CC ?= cc
CXX ?= c++
CARGO ?= cargo
PYTHON ?= python3
BUILD ?= build
CFLAGS ?= -O2 -fPIC -Wall -Wextra -Wpedantic -std=c11
CXXFLAGS ?= -O2 -fPIC -Wall -Wextra -Wpedantic -std=c++17
INCLUDES := -Iinclude

# Reproducible builds: no wall-clock timestamps or absolute source paths are
# baked into the shared libraries. Override SOURCE_DATE_EPOCH to restore the
# compiler's real date; existing CFLAGS/CXXFLAGS overrides still take effect.
SOURCE_DATE_EPOCH ?= 0
export SOURCE_DATE_EPOCH

# Probed once so older compilers/linkers keep working when a flag is missing.
REPRO_CFLAGS := -ffile-prefix-map='$(CURDIR)=.'
REPRO_LDFLAGS := -Wl,--build-id=none
ifneq ($(shell $(CC) $(REPRO_CFLAGS) -E -x c /dev/null >/dev/null 2>&1 && echo yes),yes)
REPRO_CFLAGS :=
endif
ifneq ($(shell $(CC) $(REPRO_LDFLAGS) -shared -x c /dev/null -o /dev/null >/dev/null 2>&1 && echo yes),yes)
REPRO_LDFLAGS :=
endif

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
SHARED_C := -dynamiclib
SHARED_CXX := -dynamiclib
LIB_C := $(BUILD)/libgarbage_c.dylib
LIB_CPP := $(BUILD)/libgarbage_cpp.dylib
RUST_SOURCE := rust/target/release/libgarbage_native_rust.dylib
LIB_RUST := $(BUILD)/libgarbage_rust.dylib
else
SHARED_C := -shared
SHARED_CXX := -shared
LIB_C := $(BUILD)/libgarbage_c.so
LIB_CPP := $(BUILD)/libgarbage_cpp.so
RUST_SOURCE := rust/target/release/libgarbage_native_rust.so
LIB_RUST := $(BUILD)/libgarbage_rust.so
endif

# firstword allows wrappers such as "ccache cc" in CC/CXX/CARGO.
HAVE_CC := $(shell [ -n "$(firstword $(CC))" ] && command -v $(firstword $(CC)) >/dev/null 2>&1 && echo yes)
HAVE_CXX := $(shell [ -n "$(firstword $(CXX))" ] && command -v $(firstword $(CXX)) >/dev/null 2>&1 && echo yes)
HAVE_CARGO := $(shell [ -n "$(firstword $(CARGO))" ] && command -v $(firstword $(CARGO)) >/dev/null 2>&1 && echo yes)

# STRICT=1 (also yes/true) turns a missing toolchain into an error (useful in CI).
STRICT_MODE := $(if $(filter 1 yes true,$(STRICT)),1,)
define SKIP_TOOLCHAIN
	@printf '%s\n' '$(if $(STRICT_MODE),error,warning): $(1) toolchain ($(2)) not found; $(if $(STRICT_MODE),aborting (STRICT=1),skipping optional library)' >&2; $(if $(STRICT_MODE),exit 1,:)
endef

.PHONY: all c cpp rust manifest verify check clean help

all: manifest

# Order-only prerequisites keep manifest generation after every build,
# including parallel makes, without forcing a rebuild of the libraries.
manifest: | c cpp rust
	@mkdir -p "$(BUILD)"
	@./hash_manifest.sh generate "$(BUILD)"

verify:
	@./hash_manifest.sh verify "$(BUILD)"

ifeq ($(HAVE_CC),yes)
c: $(LIB_C)
else
c:
	$(call SKIP_TOOLCHAIN,C,$(CC))
endif

C_SOURCES := c/garbage_native.c c/garbage_fuzzy.c c/pcap.c

$(LIB_C): $(C_SOURCES) include/garbage_native.h | $(BUILD)
	$(CC) $(CFLAGS) $(REPRO_CFLAGS) $(INCLUDES) $(SHARED_C) $(REPRO_LDFLAGS) -o $@ $(C_SOURCES) -lm

ifeq ($(HAVE_CXX),yes)
cpp: $(LIB_CPP)
else
cpp:
	$(call SKIP_TOOLCHAIN,C++,$(CXX))
endif

$(LIB_CPP): cpp/garbage_graph.cpp include/garbage_graph.h | $(BUILD)
	$(CXX) $(CXXFLAGS) $(REPRO_CFLAGS) $(INCLUDES) $(SHARED_CXX) $(REPRO_LDFLAGS) -o $@ cpp/garbage_graph.cpp

ifeq ($(HAVE_CARGO),yes)
rust: $(LIB_RUST)
else
rust:
	$(call SKIP_TOOLCHAIN,Rust,$(CARGO))
endif

$(LIB_RUST): rust/src/lib.rs rust/src/signatures.rs rust/src/typosquat.rs rust/Cargo.toml rust/Cargo.lock | $(BUILD)
	cd rust && $(CARGO) build --release --locked
	cp $(RUST_SOURCE) $@

$(BUILD):
	mkdir -p "$(BUILD)"

check: all
	cd .. && GARBAGE_NATIVE_DIR="$(CURDIR)/$(BUILD)" $(PYTHON) -m unittest tests.test_native
	@./hash_manifest.sh verify "$(BUILD)"

clean:
	rm -rf "$(BUILD)"
ifeq ($(HAVE_CARGO),yes)
	cd rust && $(CARGO) clean
else
	@printf '%s\n' 'warning: Rust toolchain ($(CARGO)) not found; skipping cargo clean' >&2
endif

help:
	@printf '%s\n' \
	  'Targets: all (default), c, cpp, rust, manifest, verify, check, clean, help' \
	  'C:      $(if $(HAVE_CC),$(CC),missing)' \
	  'C++:    $(if $(HAVE_CXX),$(CXX),missing)' \
	  'Rust:   $(if $(HAVE_CARGO),$(CARGO),missing)' \
	  'Build:  $(BUILD)  (override with BUILD=<dir>)' \
	  'Strict: make STRICT=1 -C native  (fail when a toolchain is missing)'
