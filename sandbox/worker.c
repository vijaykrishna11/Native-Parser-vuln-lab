/* worker.c - sandboxed parser worker (MORSE mitigation / green-team).
 * Parent reads stdin, forks; child applies rlimits + PR_SET_NO_NEW_PRIVS
 * + a raw seccomp-BPF allowlist, then parses the in-memory buffer and
 * _exit()s with the parser verdict. A crash in the child is contained:
 * the parent reports it and exits 3. Self-test modes prove the sandbox
 * actually blocks: --selftest-blocked (open must fail EPERM),
 * --selftest-alloc (1 GiB mmap must fail under RLIMIT_AS; explicit
 * mmap without MAP_NORESERVE, because glibc malloc may reserve with
 * MAP_NORESERVE and succeed under overcommit heuristics on some
 * kernels/runners even though the memory is not actually available),
 * --selftest-spin (infinite loop must be killed by RLIMIT_CPU). */
#define _GNU_SOURCE
#include "npr.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int install_seccomp(void) {
    /* Allow only what malloc/parse/_exit need after setup. */
    static const int allowed[] = {
        __NR_read, __NR_write, __NR_close, __NR_brk, __NR_mmap,
        __NR_munmap, __NR_mprotect, __NR_exit, __NR_exit_group,
        __NR_rt_sigreturn, __NR_fstat, __NR_lseek,
    };
    struct sock_filter prog[4 + sizeof(allowed)/sizeof(allowed[0]) + 2];
    size_t n = 0;
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_LD+BPF_W+BPF_ABS,
                        offsetof(struct seccomp_data, arch));
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP+BPF_JEQ+BPF_K,
                        AUDIT_ARCH_X86_64, 1, 0);
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET+BPF_K,
                        SECCOMP_RET_KILL_PROCESS);
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_LD+BPF_W+BPF_ABS,
                        offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < sizeof(allowed)/sizeof(allowed[0]); i++)
        prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP+BPF_JEQ+BPF_K,
                            (unsigned)allowed[i],
                            (unsigned)(sizeof(allowed)/sizeof(allowed[0]) - i), 0);
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET+BPF_K,
                        SECCOMP_RET_ERRNO | EPERM);
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_RET+BPF_K,
                        SECCOMP_RET_ALLOW);
    struct sock_fprog fprog = { .len = (unsigned short)n, .filter = prog };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fprog);
}

static int apply_rlimits(void) {
    struct rlimit rl;
    rl = (struct rlimit){1, 1};            setrlimit(RLIMIT_CPU, &rl);
    /* ASan builds need a far larger virtual reservation; allow the
     * operator to raise the cap explicitly (default stays 256 MiB). */
    const char *as_env = getenv("NPR_SANDBOX_AS_MB");
    unsigned long as_mb = as_env ? strtoul(as_env, NULL, 10) : 256ul;
    if (as_mb < 16 || as_mb > 65536) as_mb = 256;
    rl = (struct rlimit){as_mb<<20, as_mb<<20};
    if (setrlimit(RLIMIT_AS, &rl) != 0) return -1;
    rl = (struct rlimit){16, 16};          setrlimit(RLIMIT_NOFILE, &rl);
    rl = (struct rlimit){0, 0};            setrlimit(RLIMIT_FSIZE, &rl);
    rl = (struct rlimit){0, 0};            setrlimit(RLIMIT_CORE, &rl);
    return 0;
}

static uint8_t *read_all(size_t *out_len) {
    size_t cap = 8192, len = 0; uint8_t *buf = malloc(cap);
    if (!buf) return NULL;
    for (;;) {
        if (len == cap) { cap *= 2; uint8_t *g = realloc(buf, cap);
            if (!g) { free(buf); return NULL; } buf = g; }
        ssize_t r = read(0, buf + len, cap - len);
        if (r < 0) { free(buf); return NULL; }
        if (r == 0) break; len += (size_t)r;
        if (len > (16u<<20)) { free(buf); return NULL; }
    }
    *out_len = len; return buf;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "parse";
    size_t len = 0; uint8_t *data = NULL;
    if (strcmp(mode, "parse") == 0) {
        data = read_all(&len);
        if (!data) return 1;
    }
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {  /* child: sandbox, then work */
        if (apply_rlimits() != 0) _exit(91);
        if (install_seccomp() != 0) _exit(90);
        if (strcmp(mode, "--selftest-blocked") == 0) {
            int fd = open("/etc/passwd", O_RDONLY);
            _exit(fd < 0 && errno == EPERM ? 42 : 43);
        }
        if (strcmp(mode, "--selftest-alloc") == 0) {
            /* Deterministic across kernels/runners: a plain mmap is
             * accounted against RLIMIT_AS and must fail with ENOMEM
             * when it exceeds the cap. (malloc(1 GiB) returned NULL
             * locally but a non-NULL pointer on the GitHub runner,
             * where glibc's MAP_NORESERVE reservation + overcommit
             * heuristic let it "succeed" without backing memory.)
             * 42 = blocked as required; 43 = allocation genuinely
             * succeeded (sandbox failure); 44 = unexpected error. */
            errno = 0;
            void *p = mmap(NULL, 1ul << 30, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) _exit(errno == ENOMEM ? 42 : 44);
            munmap(p, 1ul << 30);
            _exit(43);
        }
        if (strcmp(mode, "--selftest-spin") == 0) {
            volatile unsigned long x = 0;
            for (;;) x++;
        }
        int rc = npr_parse(data, len);
        _exit(rc == NPR_OK ? 0 : 2);
    }
    int status = 0;
    /* Parent watchdog: 3 s wall clock, then SIGKILL. */
    for (int waited = 0; waited < 300; waited++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) goto done;
        usleep(10000);
    }
    kill(pid, SIGKILL); waitpid(pid, &status, 0);
    printf("CONTAINED timeout\n"); return 3;
done:
    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        printf(code == 0 ? "OK\n" : code == 2 ? "REJECT\n" : "CHILD_EXIT %d\n", code);
        return code;
    }
    printf("CONTAINED signal %d\n", WTERMSIG(status));
    return 3;
}
