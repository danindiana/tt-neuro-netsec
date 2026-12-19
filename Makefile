# ============================================================================
# tt-neuro-netsec Modular Polyglot Build System (C++20 + RISC-V Tensix + Rust)
#   make libs      -> Build modular C++20 static libs + libtt_neuro_capi.so
#   make cpu       -> Portable standalone Linux binary (zero tt-metal deps)
#   make tt        -> Tenstorrent Grayskull C++20 + RISC-V Tensix hardware binary
#   make rust      -> Rust workspace (tt-neuro-dpi + tt-neuro-ctl orchestrator)
#   make test      -> C++20 + Rust unit, fuzzing & adversarial audit suites
#   make test-asan -> AddressSanitizer + UndefinedBehaviorSanitizer verification
# ============================================================================

TT_METAL_HOME ?= /home/baruch/Downloads/1796921225_tenstorrent-grayskull-build-env_2026-12-10/repos/tt-metal
TT_BUILD      ?= $(TT_METAL_HOME)/build_Release

CXX_CPU       ?= g++
CXX_TT        := /usr/bin/clang++-17
AR            ?= ar

HEADERS       := $(wildcard include/*.hpp include/*.h)
UNAME_M       := $(shell uname -m)
ARCH_FLAGS    := $(if $(filter x86_64 amd64,$(UNAME_M)),-mavx2 -mfma,)

CXXFLAGS_CPU  := -std=c++20 -O3 $(ARCH_FLAGS) -fPIC -Wall -Wextra -Wno-unused-parameter -Iinclude
LDFLAGS_CPU   := -lpthread

# Tenstorrent Grayskull tt-metal v0.55.0 flags (clang++-17 + LLVM libc++ ABI)
CPM_INCLUDES  := $(addprefix -I,$(wildcard $(TT_METAL_HOME)/.cpmcache/*/*/include))
REFLECT_INC   := $(addprefix -isystem ,$(wildcard $(TT_METAL_HOME)/.cpmcache/reflect/*))

CXXFLAGS_TT   := -stdlib=libc++ -std=c++20 -O3 -mavx2 -mfma -fPIC -DTT_METAL_ENABLED \
                 -Wno-deprecated-declarations -Wno-c99-designator -Wno-shift-op-parentheses \
                 -DBOOST_CONTAINER_NO_LIB -DBOOST_CONTAINER_STATIC_LINK -DFMT_HEADER_ONLY=1 \
                 -Iinclude \
                 -I$(TT_METAL_HOME)/ttnn \
                 -I$(TT_METAL_HOME)/ttnn/cpp \
                 -I$(TT_METAL_HOME)/ttnn/cpp/ttnn/deprecated \
                 -I$(TT_METAL_HOME)/ttnn/cpp/ttnn/experimental/tt_lib \
                 -I$(TT_METAL_HOME)/tt_metal \
                 -I$(TT_METAL_HOME)/tt_metal/api \
                 -I$(TT_METAL_HOME)/tt_metal/include \
                 -I$(TT_METAL_HOME)/tt_metal/hostdevcommon/api \
                 -I$(TT_METAL_HOME)/tt_metal/third_party/umd/device/api \
                 $(CPM_INCLUDES) \
                 -isystem $(TT_METAL_HOME)/tt_metal/third_party/tracy/public \
                 $(REFLECT_INC)

LDFLAGS_TT    := -stdlib=libc++ -lc++ -lc++abi \
                 -Wl,-rpath,$(TT_BUILD)/lib \
                 -Wl,-rpath,$(TT_BUILD)/ttnn \
                 -Wl,-rpath,$(TT_BUILD)/tt_metal \
                 -Wl,-rpath,$(TT_BUILD)/tt_metal/third_party/umd/device \
                 $(TT_BUILD)/lib/_ttnn.so \
                 $(TT_BUILD)/lib/libtt_metal.so \
                 $(TT_BUILD)/lib/libdevice.so \
                 -ldl -lpthread -latomic

STATIC_LIBS   := lib/libnetsec_dpi.a lib/libnetsec_flow.a lib/libnetsec_neuro.a lib/libnetsec_tt.a

.PHONY: all libs cpu tt rust rust-tt x540-suite x540-suite-tt test test-asan clean

all: libs cpu rust

bin lib build/obj:
	mkdir -p $@

# Modular C++20 Static Libraries
build/obj/dpi_lib.o: libs/netsec-dpi/dpi_lib.cpp $(HEADERS) | build/obj
	$(CXX_CPU) $(CXXFLAGS_CPU) -c $< -o $@

build/obj/flow_lib.o: libs/netsec-flow/flow_lib.cpp $(HEADERS) | build/obj
	$(CXX_CPU) $(CXXFLAGS_CPU) -c $< -o $@

build/obj/neuro_lib.o: libs/netsec-neuro/neuro_lib.cpp $(HEADERS) | build/obj
	$(CXX_CPU) $(CXXFLAGS_CPU) -c $< -o $@

build/obj/tt_lib.o: libs/netsec-tt/tt_lib.cpp $(HEADERS) | build/obj
	$(CXX_CPU) $(CXXFLAGS_CPU) -c $< -o $@

lib/libnetsec_dpi.a: build/obj/dpi_lib.o | lib
	$(AR) rcs $@ $<

lib/libnetsec_flow.a: build/obj/flow_lib.o | lib
	$(AR) rcs $@ $<

lib/libnetsec_neuro.a: build/obj/neuro_lib.o | lib
	$(AR) rcs $@ $<

lib/libnetsec_tt.a: build/obj/tt_lib.o | lib
	$(AR) rcs $@ $<

# Clean C99 FFI Shared Libraries (CPU portable + Tenstorrent Grayskull hardware!)
lib/libtt_neuro_capi.so: libs/netsec-capi/tt_neuro_capi.cpp $(HEADERS) | lib
	$(CXX_CPU) $(CXXFLAGS_CPU) -shared -o $@ $< $(LDFLAGS_CPU)

lib/libtt_neuro_capi_tt.so: libs/netsec-capi/tt_neuro_capi.cpp $(HEADERS) | lib
	$(CXX_TT) $(CXXFLAGS_TT) -shared -o $@ $< $(LDFLAGS_TT)

libs: $(STATIC_LIBS) lib/libtt_neuro_capi.so

# Portable Standalone CPU CLI (linked against modular static libraries)
cpu: bin/tt-neuro-netsec

bin/tt-neuro-netsec: src/main.cpp $(STATIC_LIBS) $(HEADERS) | bin
	$(CXX_CPU) $(CXXFLAGS_CPU) -o $@ src/main.cpp $(STATIC_LIBS) $(LDFLAGS_CPU)

# Tenstorrent Grayskull C++20 + Custom RISC-V Tensix Hardware CLI
tt: bin/tt-neuro-netsec-tt

bin/tt-neuro-netsec-tt: src/main.cpp $(HEADERS) | bin
	$(CXX_TT) $(CXXFLAGS_TT) -o $@ src/main.cpp $(LDFLAGS_TT)

# Deep Intel X540-T2 <-> Dual Grayskull Hardware Integration Suite
x540-suite: bin/x540_integration_suite
bin/x540_integration_suite: src/x540_integration_suite.cpp $(HEADERS) | bin
	$(CXX_CPU) $(CXXFLAGS_CPU) -o $@ src/x540_integration_suite.cpp $(LDFLAGS_CPU)

x540-suite-tt: bin/x540_integration_suite_tt
bin/x540_integration_suite_tt: src/x540_integration_suite.cpp $(HEADERS) | bin
	$(CXX_TT) $(CXXFLAGS_TT) -o $@ src/x540_integration_suite.cpp $(LDFLAGS_TT)

# Compiled Rust Workspace (tt-neuro-dpi + tt-neuro-ctl + Ratatui tt-neuro-tui)
rust: lib/libtt_neuro_capi.so | bin
	cd rust && TT_NEURO_CAPI_LIB=tt_neuro_capi sh -c 'cargo build --release --offline || cargo build --release'
	cp rust/target/release/tt-neuro-ctl bin/tt-neuro-ctl
	cp rust/target/release/tt-neuro-tui bin/tt-neuro-tui

# Compiled Rust Orchestrator & Ratatui TUI linked directly to Physical Dual-Grayskull Silicon C-ABI!
rust-tt: lib/libtt_neuro_capi_tt.so | bin
	cd rust && TT_NEURO_CAPI_LIB=tt_neuro_capi_tt sh -c 'cargo build --release --offline --target-dir target-tt || cargo build --release --target-dir target-tt'
	cp rust/target-tt/release/tt-neuro-ctl bin/tt-neuro-ctl-tt
	cp rust/target-tt/release/tt-neuro-tui bin/tt-neuro-tui-tt

# Sanitizers & Full Unit/Fuzz/Audit Test Suites
bin/unit_tests_asan: tests/test_suite.cpp $(HEADERS) | bin
	$(CXX_CPU) -std=c++20 -O2 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -Iinclude -o $@ tests/test_suite.cpp $(LDFLAGS_CPU)

test: libs cpu rust
	./bin/tt-neuro-netsec audit
	./bin/tt-neuro-netsec hw-info
	./bin/tt-neuro-netsec gen-pcap --pcap /tmp/tt_neuro_smoke.pcap --benign 120 --attacks 10
	./bin/tt-neuro-ctl telemetry
	./bin/tt-neuro-ctl fuzz --count 25000
	./bin/tt-neuro-ctl inspect-pcap /tmp/tt_neuro_smoke.pcap
	./bin/tt-neuro-ctl serve-metrics --once
	./bin/tt-neuro-tui --check-render
	cd rust && TT_NEURO_CAPI_LIB=tt_neuro_capi sh -c 'cargo test --offline || cargo test'
	rm -f /tmp/tt_neuro_smoke.pcap

test-asan: bin/unit_tests_asan
	./bin/unit_tests_asan

clean:
	rm -rf bin lib build rust/target rust/target-tt
