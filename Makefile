# Native Parser Vulnerability Research Lab (flagship expansion)
#   make            build vuln + fixed CLI parsers (gcc, ASan/UBSan)
#   make test       v1 regression suite (33 checks)
#   make test-all   v1 + every module gate (static, differential, RE,
#                   sandbox, service, detection, identity, AI-sec,
#                   SBOM, secret scan, TLS) -- the one full command
#   make seeds      regenerate corpus/seeds/*.hex
#   make fuzz-libfuzzer  libFuzzer harness vs FIXED parser (CI clang)
#   make coverage   gcov line coverage of fixed/npr.c
#   make clean
CC      ?= gcc
CLANG   ?= clang
CFLAGS  ?= -g -O1 -Wall -Wextra -fno-omit-frame-pointer
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=all
INCLUDE := -Ilab/include
BUILD   := build
.PHONY: all test test-all seeds fuzz-libfuzzer coverage clean track-b track-b-campaign
all: $(BUILD)/parse_vuln $(BUILD)/parse_fixed
$(BUILD):
	mkdir -p $(BUILD)
$(BUILD)/parse_vuln: lab/vuln/npr.c lab/cli/main.c lab/include/npr.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDE) lab/vuln/npr.c lab/cli/main.c -o $@
$(BUILD)/parse_fixed: lab/fixed/npr.c lab/cli/main.c lab/include/npr.h | $(BUILD)
	$(CC) $(CFLAGS) $(SAN) $(INCLUDE) lab/fixed/npr.c lab/cli/main.c -o $@
test: all seeds
	python3 tests/run_tests.py
test-all: all seeds
	python3 tests/run_all.py
seeds:
	python3 harness/make_seeds.py
fuzz-libfuzzer: harness/fuzz_npr.c lab/fixed/npr.c lab/include/npr.h | $(BUILD)
	$(CLANG) -g -O1 $(INCLUDE) -fsanitize=fuzzer,address,undefined \
		harness/fuzz_npr.c lab/fixed/npr.c -o $(BUILD)/fuzz_npr_fixed
coverage: | $(BUILD)
	$(CC) -g -O0 --coverage $(INCLUDE) lab/fixed/npr.c lab/cli/main.c \
		-o $(BUILD)/parse_fixed_cov
	python3 tools/materialize_hex.py $(BUILD)/fixtures corpus/seeds tests/regressions
	@for f in $(BUILD)/fixtures/*.bin; do \
		./$(BUILD)/parse_fixed_cov "$$f" >/dev/null 2>&1 || true; \
	done
	gcov -o $(BUILD) $(BUILD)/parse_fixed_cov-npr.gcda | head -3
	rm -f npr.c.gcov
clean:
	rm -rf $(BUILD)

# Track B: real open-source parser (TinyXML2 11.0.0, pinned). Needs
# network on first fetch; deliberately NOT part of test-all/CI so the
# master gate stays hermetic. Crash artifacts stay in build/ (ignored).
track-b:
	sh audit/track-b/build.sh
track-b-campaign: track-b
	python3 audit/track-b/run_campaign.py --target build/track-b/harness \
	    --seeds build/track-b/seeds --seconds 900 --workers 4 \
	    --crash-dir build/track-b/crashes \
	    --out build/track-b/results.json
