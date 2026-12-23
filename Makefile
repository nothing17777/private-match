# Works with a system libsodium (pkg-config) or one built in third_party/sodium.
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror -pthread
SANFLAGS := -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_SECONDS ?= 60

LOCAL := third_party/sodium
ifneq ($(wildcard $(LOCAL)/include/sodium.h),)
  SODIUM_CFLAGS := -isystem $(LOCAL)/include
  SODIUM_LIBS := $(LOCAL)/lib/libsodium.a
else
  SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
  SODIUM_LIBS := $(shell pkg-config --libs libsodium 2>/dev/null || echo -lsodium)
endif

LIB := $(filter-out src/main.cpp,$(wildcard src/*.cpp))
HDR := $(wildcard src/*.hpp)
LINK = $(CXX) $(CXXFLAGS) $(SODIUM_CFLAGS) -Isrc $(filter %.cpp,$^) -o $@ $(SODIUM_LIBS)

TOOLS := build/bench build/attack_hashes build/attack_dp build/export_transcript build/export_vectors

all: build/pmatch $(TOOLS)

build:
	mkdir -p build

build/pmatch: src/main.cpp $(LIB) $(HDR) | build
	$(LINK)

build/%: tools/%.cpp $(LIB) $(HDR) | build
	$(LINK)

build/pmatch_san: src/main.cpp $(LIB) $(HDR) | build
	$(LINK) $(SANFLAGS)

build/test_pmatch: tests/test_main.cpp $(LIB) $(HDR) | build
	$(LINK) $(SANFLAGS)

build/fuzz: tests/fuzz.cpp $(LIB) $(HDR) | build
	$(LINK) $(SANFLAGS)

test: build/test_pmatch build/pmatch_san build/fuzz
	./build/test_pmatch
	sh tests/cli.sh build/pmatch_san
	./build/fuzz 45

fuzz: build/fuzz
	./build/fuzz $(FUZZ_SECONDS)

bench: build/bench
	./build/bench

attacks: build/attack_hashes build/attack_dp
	./build/attack_hashes
	./build/attack_dp

transcript: build/export_transcript build/export_vectors
	./build/export_transcript docs/transcript.js

vectors: build/export_vectors
	./build/export_vectors > tests/web_vectors.json

clean:
	rm -rf build

.PHONY: all test fuzz bench attacks transcript vectors clean
