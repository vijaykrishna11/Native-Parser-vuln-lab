# Native Parser Vulnerability Research Lab
#
#   make            build vuln + fixed CLI parsers (gcc, ASan/UBSan)
#   make test       build, then run the regression test suite
#   make seeds      regenerate corpus/seeds/*.bin from harness/make_seeds.py
#   make fuzz-libfuzzer   build the libFuzzer harness against the FIXED parser
#                         (needs clang with libFuzzer/ASan runtimes; CI has
#                         them, some local installs do not)
#   make coverage   gcov line coverage of fixed/npr.c over corpus+regressions
#   make clean

CC      ?= gcc
CLANG   ?= clang
CFLAGS  ?= -g -O1 -Wall -Wextra -fno-omit-frame-pointer
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=all
INCLUDE := -Ilab/include
BUILD   := build

.PHONY: all test seeds fuzz-libfuzzer coverage clean

all: $(BUILD)/parse_vuln $(BUILD)/parse_fixed

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/parse_vuln: lab/vuln/npr.c lab/cli/main.c lab/include/npr.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDE) lab/vuln/npr.c lab/cli/main.c -o $@

$(BUILD)/parse_fixed: lab/fixed/npr.c lab/cli/main.c lab/include/npr.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDE) lab/fixed/npr.c lab/cli/main.c -o $@

test: all seeds
	python3 tests/run_tests.py

seeds:
	python3 harness/make_seeds.py

fuzz-libfuzzer: harness/fuzz_npr.c lab/fixed/npr.c lab/include/npr.h | $(BUILD)
	$(CLANG) -g -O1 $(INCLUDE) -fsanitize=fuzzer,address,undefined \
		harness/fuzz_npr.c lab/fixed/npr.c -o $(BUILD)/fuzz_npr_fixed

coverage: | $(BUILD)
	$(CC) -g -O0 --coverage $(INCLUDE) lab/fixed/npr.c lab/cli/main.c \
		-o $(BUILD)/parse_fixed_cov
	@for f in corpus/seeds/*.bin tests/regressions/*.bin; do \
		./$(BUILD)/parse_fixed_cov "$$f" >/dev/null 2>&1 || true; \
	done
	gcov -o $(BUILD) $(BUILD)/parse_fixed_cov-npr.gcda | head -3
	rm -f npr.c.gcov

clean:
	rm -rf $(BUILD)
