CC := xcrun clang
AR := xcrun ar
PYTHON ?= uv run --no-cache --offline python
KDK ?= kdk
CONFIG ?= release
BUILD_DIR ?= build/$(CONFIG)
CLANG_FORMAT ?= $(shell brew --prefix llvm@21)/bin/clang-format

GUM_DEVKIT := vendor/frida-gum-devkit
GUM_VERSION := 17.32.1
GUM_ARCHIVE_SHA256 := 2ff74a282c03c18934bcb3abb24ac1ff58d75e629dd1a9e101b61d33d0f4d26e
GUM_URL := https://github.com/frida/frida/releases/download/$(GUM_VERSION)/frida-gum-devkit-$(GUM_VERSION)-macos-x86_64.tar.xz
GUM_LDLIBS := -L$(GUM_DEVKIT) -lfrida-gum -lm -lresolv -lbsm

ARCH_FLAGS := -arch x86_64
CPPFLAGS += -Ilibimg4lift/include -I$(BUILD_DIR)/generated -isystem $(GUM_DEVKIT)
CFLAGS += -std=gnu17 -g -Wall -Wextra -Werror
ifeq ($(CONFIG),release)
CFLAGS += -O2
else ifeq ($(CONFIG),debug)
CFLAGS += -O0
else ifeq ($(CONFIG),asan)
CFLAGS += -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
LDFLAGS += -fsanitize=address,undefined
else
$(error Unknown CONFIG '$(CONFIG)'; use release, debug or asan)
endif

LIB_SOURCES := libimg4lift/macho.c libimg4lift/runtime.c libimg4lift/session.c libimg4lift/img4.c
CLI_SOURCES := img4verify/main.c img4verify/selftest.c
TRACE_SOURCES := img4trace/main.c img4trace/coverage.c

LIB_OBJECTS := $(addprefix $(BUILD_DIR)/obj/,$(LIB_SOURCES:.c=.o))
CLI_OBJECTS := $(addprefix $(BUILD_DIR)/obj/,$(CLI_SOURCES:.c=.o))
TRACE_OBJECTS := $(addprefix $(BUILD_DIR)/obj/,$(TRACE_SOURCES:.c=.o))
ALL_OBJECTS := $(LIB_OBJECTS) $(CLI_OBJECTS) $(TRACE_OBJECTS)

LIBRARY := $(BUILD_DIR)/lib/libimg4lift.a
CLI := $(BUILD_DIR)/bin/img4verify
TRACE_CLI := $(BUILD_DIR)/bin/img4trace
ABI_HEADER := $(BUILD_DIR)/generated/img4lift/abi_generated.h
KDK_STAMP := $(BUILD_DIR)/generated/kdk.path
KDK_IMAGE4 := $(KDK)/System/Library/Extensions/AppleImage4.kext/Contents/MacOS/AppleImage4
KDK_CRYPTO := $(KDK)/System/Library/Extensions/corecrypto.kext/Contents/MacOS/corecrypto

.PHONY: all img4verify libimg4lift img4trace abi check clean fmt FORCE
all: img4verify
img4verify: $(CLI)
libimg4lift: $(LIBRARY)
img4trace: $(TRACE_CLI)

$(KDK_STAMP): FORCE
	@mkdir -p "$(@D)"
	@printf '%s\n' "$(abspath $(KDK))" > "$@.tmp"
	@cmp -s "$@.tmp" "$@" && rm "$@.tmp" || mv "$@.tmp" "$@"

$(ABI_HEADER): tools/extract_abi.py $(KDK_IMAGE4) $(KDK_CRYPTO) $(KDK_STAMP)
	$(PYTHON) tools/extract_abi.py --kdk "$(KDK)" --output "$@"
	touch "$@"

abi: $(KDK_STAMP)
	$(PYTHON) tools/extract_abi.py --kdk "$(KDK)" --output "$(ABI_HEADER)"
	touch "$(ABI_HEADER)"

$(BUILD_DIR)/obj/%.o: %.c $(ABI_HEADER)
	@mkdir -p "$(@D)"
	$(CC) $(ARCH_FLAGS) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c "$<" -o "$@"

$(TRACE_OBJECTS): | $(GUM_DEVKIT)/libfrida-gum.a

$(LIBRARY): $(LIB_OBJECTS)
	@mkdir -p "$(@D)"
	$(AR) rcs "$@" $(LIB_OBJECTS)

$(CLI): $(CLI_OBJECTS) $(LIBRARY)
	@mkdir -p "$(@D)"
	$(CC) $(ARCH_FLAGS) $(LDFLAGS) $(CLI_OBJECTS) $(LIBRARY) $(LDLIBS) -o "$@"

$(GUM_DEVKIT)/libfrida-gum.a:
	@mkdir -p "$(GUM_DEVKIT)"
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	    curl -L --fail -o "$$tmp/devkit.tar.xz" "$(GUM_URL)" && \
	    echo "$(GUM_ARCHIVE_SHA256)  $$tmp/devkit.tar.xz" | shasum -a 256 -c - && \
	    tar -xJf "$$tmp/devkit.tar.xz" -C "$$tmp" && \
	    cp "$$tmp/libfrida-gum.a" "$$tmp/frida-gum.h" "$(GUM_DEVKIT)/"

$(TRACE_CLI): $(TRACE_OBJECTS) $(LIBRARY) $(GUM_DEVKIT)/libfrida-gum.a
	@mkdir -p "$(@D)"
	$(CC) $(ARCH_FLAGS) $(LDFLAGS) $(TRACE_OBJECTS) $(LIBRARY) $(GUM_LDLIBS) -o "$@"

check: $(CLI)
	"$(CLI)" --kdk "$(KDK)" selftest
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	    openssl genrsa -out "$$tmp/rsa.pem" 4096 && \
	    openssl rsa -traditional -in "$$tmp/rsa.pem" -outform DER -out "$$tmp/rsa.der" && \
	    "$(CLI)" --kdk "$(KDK)" hybrid-selftest "$$tmp/rsa.der"

fmt:
	$(CLANG_FORMAT) -i $(LIB_SOURCES) $(CLI_SOURCES) $(TRACE_SOURCES) \
	    $(wildcard libimg4lift/include/img4lift/*.h img4verify/*.h img4trace/*.h)

clean:
	rm -rf "$(BUILD_DIR)"

-include $(ALL_OBJECTS:.o=.d)
