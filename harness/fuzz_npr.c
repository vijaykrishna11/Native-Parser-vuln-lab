/*
 * harness/fuzz_npr.c - libFuzzer harness for the NPR1 parser.
 *
 * Build against the FIXED parser (CI does this and runs a short campaign
 * that must pass clean):
 *   clang -g -O1 -Ilab/include -fsanitize=fuzzer,address,undefined \
 *       harness/fuzz_npr.c lab/fixed/npr.c -o build/fuzz_npr_fixed
 *   ./build/fuzz_npr_fixed -dict=harness/npr.dict corpus/seeds \
 *       -max_total_time=60 -max_len=4096
 *
 * The same harness can be built against lab/vuln/npr.c to watch libFuzzer
 * rediscover the planted bugs. Note: the local development machine used
 * for the first campaign lacked clang's libFuzzer/ASan runtimes, so the
 * local campaign in campaigns/ was run with a Python mutational fuzzer
 * driving the gcc ASan/UBSan build instead. libFuzzer runs in CI.
 */
#include "npr.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)npr_parse(data, size);
    return 0;
}
