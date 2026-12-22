#define _POSIX_C_SOURCE 200809L
#include <elf.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static FILE* g_log_file = NULL;

static void log_msg(const char* fmt, ...) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_info;
    localtime_r(&ts.tv_sec, &tm_info);

    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%H:%M:%S", &tm_info);

    char msg_buf[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg_buf, sizeof(msg_buf), fmt, args);
    va_end(args);

    printf("[%s.%03ld] %s\n", time_buf, ts.tv_nsec / 1000000L, msg_buf);
    fflush(stdout);

    if (g_log_file) {
        fprintf(g_log_file, "[%s.%03ld] %s\n", time_buf, ts.tv_nsec / 1000000L, msg_buf);
        fflush(g_log_file);
    }
}

static const char* syscall_name_x86_64(unsigned long long num) {
    switch (num) {
        case 0: return "read";
        case 1: return "write";
        case 2: return "open";
        case 3: return "close";
        case 4: return "stat";
        case 5: return "fstat";
        case 6: return "lstat";
        case 9: return "mmap";
        case 10: return "mprotect";
        case 11: return "munmap";
        case 12: return "brk";
        case 13: return "rt_sigaction";
        case 14: return "rt_sigprocmask";
        case 16: return "ioctl";
        case 21: return "access";
        case 39: return "getpid";
        case 56: return "clone";
        case 57: return "fork";
        case 58: return "vfork";
        case 59: return "execve";
        case 60: return "exit";
        case 61: return "wait4";
        case 79: return "getcwd";
        case 231: return "exit_group";
        case 257: return "openat";
        case 262: return "newfstatat";
        default: return "syscall";
    }
}

static bool is_noisy_syscall(unsigned long long num) {
    return (num == 11 || num == 13 || num == 14);
}

static void print_elf_hex(const char* filepath, size_t max_bytes) {
    FILE* f = fopen(filepath, "rb");
    if (!f) {
        log_msg("[ERREUR] Impossible d'ouvrir %s pour le dump HEX: %s", filepath, strerror(errno));
        return;
    }

    log_msg("=== DETAILS BINAIRE (ELF / HEX) : %s ===", filepath);

    Elf64_Ehdr eh;
    if (fread(&eh, 1, sizeof(eh), f) == sizeof(eh) &&
        memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0) {
        const char* cls = (eh.e_ident[EI_CLASS] == ELFCLASS64) ? "64-bit" :
                          (eh.e_ident[EI_CLASS] == ELFCLASS32) ? "32-bit" : "Inconnu";
        log_msg("[INFO] Signature ELF valide | Classe: %s | Entry: 0x%llx | Sections: %u",
                cls, (unsigned long long)eh.e_entry, (unsigned)eh.e_shnum);
    } else {
        log_msg("[INFO] Pas un en-tete ELF64 standard (ou script/wrapper).");
    }

    fseek(f, 0, SEEK_SET);
    unsigned char buf[16];
    size_t offset = 0;
    size_t n;

    while (offset < max_bytes && (n = fread(buf, 1, sizeof(buf), f)) > 0) {
        char line[128];
        int pos = snprintf(line, sizeof(line), "%08zX  ", offset);

        for (size_t i = 0; i < 16; i++) {
            if (i < n) {
                pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%02X ", buf[i]);
            } else {
                pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "   ");
            }
        }

        pos += snprintf(line + pos, sizeof(line) - (size_t)pos, " |");
        for (size_t i = 0; i < n; i++) {
            unsigned char c = buf[i];
            line[pos++] = (c >= 32 && c <= 126) ? (char)c : '.';
        }
        line[pos++] = '|';
        line[pos] = '\0';

        log_msg("%s", line);
        offset += n;
    }

    log_msg("==========================================");
    fclose(f);
}

static void print_usage(const char* prog) {
    printf("Usage: %s -exep <chemin_binaire> [-bd] [-o fichier.log] [-no-noise] [-follow]\n", prog);
}

int main(int argc, char* argv[]) {
    const char* bin_path = NULL;
    const char* log_path = NULL;
    bool binary_detail = false;
    bool no_noise = false;
    bool follow_forks = false;
    int target_arg_idx = -1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-exep") == 0 && i + 1 < argc) {
            bin_path = argv[++i];
            target_arg_idx = i;
        } else if (strcmp(argv[i], "-bd") == 0) {
            binary_detail = true;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else if (strcmp(argv[i], "-no-noise") == 0) {
            no_noise = true;
        } else if (strcmp(argv[i], "-follow") == 0) {
            follow_forks = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (!bin_path) {
        print_usage(argv[0]);
        return 1;
    }

    if (log_path) {
        g_log_file = fopen(log_path, "a");
        if (!g_log_file) {
            perror("fopen log");
            return 1;
        }
    }

    if (binary_detail) {
        print_elf_hex(bin_path, 256);
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        if (g_log_file) fclose(g_log_file);
        return 1;
    }

    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace TRACEME");
            _exit(1);
        }
        raise(SIGSTOP);

        int child_argc = argc - target_arg_idx;
        char** child_argv = calloc((size_t)child_argc + 1, sizeof(char*));
        if (!child_argv) _exit(1);

        child_argv[0] = (char*)bin_path;
        for (int i = 1; i < child_argc; i++) {
            child_argv[i] = argv[target_arg_idx + i];
        }
        child_argv[child_argc] = NULL;

        execv(bin_path, child_argv);
        fprintf(stderr, "[ERREUR] execv(%s): %s\n", bin_path, strerror(errno));
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        if (g_log_file) fclose(g_log_file);
        return 1;
    }

    long ptrace_opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEEXIT;
    if (follow_forks) {
        ptrace_opts |= PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    }
    ptrace(PTRACE_SETOPTIONS, pid, 0, ptrace_opts);

    log_msg("[LOGGER] Attache au PID %d (%s)", pid, bin_path);
    ptrace(PTRACE_SYSCALL, pid, 0, 0);

    bool in_syscall = false;
    unsigned long long last_syscall = 0;
    bool skip_ret = false;

    while (true) {
        pid_t wp = waitpid(-1, &status, 0);
        if (wp < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            perror("waitpid loop");
            break;
        }

        if (WIFEXITED(status)) {
            log_msg("[PROC %d] Termine (code=%d)", wp, WEXITSTATUS(status));
            if (wp == pid) break;
            continue;
        }

        if (WIFSIGNALED(status)) {
            log_msg("[PROC %d] Tue par signal %d", wp, WTERMSIG(status));
            if (wp == pid) break;
            continue;
        }

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            int event = (status >> 16) & 0xFFFF;

            if (event == PTRACE_EVENT_EXIT) {
                unsigned long exit_data = 0;
                if (ptrace(PTRACE_GETEVENTMSG, wp, 0, &exit_data) == 0) {
                    log_msg("[EVENT %d] PTRACE_EVENT_EXIT (raw=0x%lx)", wp, exit_data);
                }
                ptrace(PTRACE_SYSCALL, wp, 0, 0);
                continue;
            }

            if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE) {
                unsigned long child_pid = 0;
                if (ptrace(PTRACE_GETEVENTMSG, wp, 0, &child_pid) == 0) {
                    log_msg("[EVENT %d] Nouveau processus/thread enfant PID %lu", wp, child_pid);
                }
                ptrace(PTRACE_SYSCALL, wp, 0, 0);
                continue;
            }

            if (sig == (SIGTRAP | 0x80)) {
#ifdef __x86_64__
                struct user_regs_struct regs;
                if (ptrace(PTRACE_GETREGS, wp, 0, &regs) == 0) {
                    if (!in_syscall) {
                        last_syscall = regs.orig_rax;
                        skip_ret = (no_noise && is_noisy_syscall(last_syscall));
                        if (!skip_ret) {
                            log_msg("[SYSCALL %d] %s (%llu) | RDI=0x%llx RSI=0x%llx RDX=0x%llx",
                                    wp, syscall_name_x86_64(last_syscall), last_syscall,
                                    (unsigned long long)regs.rdi,
                                    (unsigned long long)regs.rsi,
                                    (unsigned long long)regs.rdx);
                        }
                        in_syscall = true;
                    } else {
                        if (!skip_ret) {
                            log_msg("   -> [RET %d] %s = %lld (0x%llx)",
                                    wp, syscall_name_x86_64(last_syscall),
                                    (long long)regs.rax, (unsigned long long)regs.rax);
                        }
                        in_syscall = false;
                        skip_ret = false;
                    }
                }
#endif
                ptrace(PTRACE_SYSCALL, wp, 0, 0);
                continue;
            }

            int deliver_sig = (sig == SIGTRAP) ? 0 : sig;
            if (deliver_sig != 0) {
                log_msg("[SIGNAL %d] Relais du signal %d", wp, deliver_sig);
            }
            ptrace(PTRACE_SYSCALL, wp, 0, deliver_sig);
        }
    }

    if (g_log_file) fclose(g_log_file);
    return 0;
}
