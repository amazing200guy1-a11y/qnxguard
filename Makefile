# QNXGuard Dual-Target Makefile (QNX Neutrino 8.0 SDP + Host C++17 Verification)

QCC       ?= qcc
QNX_ARCH  ?= gcc_ntox86_64
CXX       ?= g++
NODE      ?= node

STD_FLAGS := -std=c++17 -O3 -Wall -Wextra -Werror
QCC_FLAGS := -V$(QNX_ARCH) $(STD_FLAGS) -D__QNXNTO__

ifeq ($(OS),Windows_NT)
	EXE := .exe
	MKDIR_BUILD = if not exist build mkdir build
	RM_BUILD = if exist build rmdir /s /q build
else
	EXE :=
	MKDIR_BUILD = mkdir -p build
	RM_BUILD = rm -rf build
endif

HOST_BIN      := build/qnx_sentinel$(EXE)
HOST_TEST_BIN := build/qnx_sentinel_test$(EXE)
QNX_BIN       := build/qnx_sentinel_qnx8

.PHONY: all host qnx test test-cpp test-node clean

all: host

host: $(HOST_BIN)

$(HOST_BIN): src/qnx_sentinel.cpp src/qnx_sentinel.hpp
	$(MKDIR_BUILD)
	$(CXX) $(STD_FLAGS) src/qnx_sentinel.cpp -o $(HOST_BIN)

$(HOST_TEST_BIN): src/qnx_sentinel.cpp src/qnx_sentinel.hpp test/qnx_sentinel_test.cpp
	$(MKDIR_BUILD)
	$(CXX) $(STD_FLAGS) -DQNXGUARD_NO_MAIN src/qnx_sentinel.cpp test/qnx_sentinel_test.cpp -o $(HOST_TEST_BIN)

qnx: src/qnx_sentinel.cpp src/qnx_sentinel.hpp
	$(MKDIR_BUILD)
	$(QCC) $(QCC_FLAGS) src/qnx_sentinel.cpp -o $(QNX_BIN)

test-cpp: $(HOST_TEST_BIN)
	./$(HOST_TEST_BIN)

test-node:
	$(NODE) test/qnxguard.test.js

test: test-cpp test-node

clean:
	$(RM_BUILD)
