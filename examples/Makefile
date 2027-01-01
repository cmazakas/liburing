root ?= ..

CPPFLAGS ?=
override CPPFLAGS += -D_GNU_SOURCE -I../src/include/ -I$(root)/src/include/
CFLAGS ?= -g -O2 -Wall
LDFLAGS ?=
override LDFLAGS += -L../src/ -luring

include $(root)/Makefile.quiet

ifneq ($(MAKECMDGOALS),clean)
include ../config-host.mak
endif

VPATH = $(root)/examples

LDFLAGS ?=
override LDFLAGS += -L../src/ -luring -lpthread

ifeq ($(CONFIG_USE_SANITIZER),y)
	override CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -fno-optimize-sibling-calls
	override CPPFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -fno-optimize-sibling-calls
	override LDFLAGS += -fsanitize=address,undefined
endif

ifeq ($(CONFIG_USE_TSAN),y)
	override CFLAGS += -fsanitize=thread -fno-omit-frame-pointer -fno-optimize-sibling-calls
	override CPPFLAGS += -fsanitize=thread -fno-omit-frame-pointer -fno-optimize-sibling-calls
	override LDFLAGS += -fsanitize=thread -ltsan
endif

example_srcs := \
	io_uring-close-test.c \
	io_uring-cp.c \
	io_uring-test.c \
	io_uring-udp.c \
	link-cp.c \
	napi-busy-poll-client.c \
	napi-busy-poll-server.c \
	poll-bench.c \
	reg-wait.c \
	send-zerocopy.c \
	rsrc-update-bench.c \
	proxy.c \
	zcrx.c \
	kdigest.c \
	echo-server.c

all_targets :=


ifdef CONFIG_HAVE_UCONTEXT
	example_srcs += ucontext-cp.c
endif
all_targets += ucontext-cp helpers.o

example_targets := $(patsubst %.c,%,$(patsubst %.cc,%,$(example_srcs)))
rust_example_targets := $(patsubst %.c,%-rs,$(patsubst %.cc,%-rs,$(example_srcs)))
rust_example_targets += ucontext-cp-rs
all_targets += $(example_targets)

helpers = helpers.o

all: $(example_targets)

CARGO_TOOLCHAIN ?= x86_64-unknown-linux-gnu
CARGO_FLAGS ?= --profile release-with-debug --target $(CARGO_TOOLCHAIN)
OBJCOPY ?= objcopy

RUSTFLAGS ?=

ifeq ($(CONFIG_USE_SANITIZER),y)
	CARGO_FLAGS += -Zbuild-std --features sanitizers
	RUSTFLAGS += -Zsanitizer=address
endif

RS_ARTIFACT_DIR := output/rs
RS_HEADERS := $(wildcard $(root)/test/liburing_rs/*.h)

$(RS_ARTIFACT_DIR)/liburing_rs_test.a: FORCE
	+ CC=$(CC) CXX=$(CXX) RUSTFLAGS="$(RUSTFLAGS)" cargo +nightly clippy $(CARGO_FLAGS)
	+ CC=$(CC) CXX=$(CXX) RUSTFLAGS="$(RUSTFLAGS)" cargo +nightly build $(CARGO_FLAGS) -Z unstable-options --artifact-dir $(RS_ARTIFACT_DIR) --manifest-path ../test/Cargo.toml

liburing_rs_test.a: $(RS_ARTIFACT_DIR)/liburing_rs_test.a
	$(OBJCOPY) --weaken-symbol io_uring_get_sqe $< $@

liburing_rs: liburing_rs_test.a

liburing_rs_examples: $(rust_example_targets)

helpers.o: helpers.c
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ -c $<

%: %.c $(helpers) ../src/liburing.a
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(helpers) $(LDFLAGS)

%-rs: %.c $(helpers) $(RS_HEADERS) liburing_rs_test.a
	$(QUIET_CC)$(CC) -I$(root)/test/liburing_rs $(CPPFLAGS) $(CFLAGS) -o $@ $< $(helpers) liburing_rs_test.a $(LDFLAGS)

clean:
	@rm -f $(all_targets) $(rust_example_targets) liburing_rs_test.a
	@rm -rf output/

.PHONY: all clean liburing_rs liburing_rs_examples FORCE
