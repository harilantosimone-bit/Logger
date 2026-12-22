#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <elf.h>

void print_elf_hex(const char* filepath, size_t max_bytes) {
    FILE* f = fopen(filepath, "rb");
    if (!f) {
        perror("fopen");
        return;
    }

    printf("\n=== DETAILS BINAIRE (ELF / HEX) : %s ===\n", filepath);
    Elf64_Ehdr eh;
    if (fread(&eh, sizeof(eh), 1, f) == 1 && memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0) {
        printf("[INFO] Signature ELF valide.\n");
        printf("[INFO] Classe: %s\n", eh.e_ident[EI_CLASS] == ELFCLASS64 ? "64-bit" : "32-bit");
        printf("[INFO] Point d'entree: 0x%lx\n", (unsigned long)eh.e_entry);
    }

    fseek(f, 0, SEEK_SET);
    unsigned char buf[16];
    size_t offset = 0, n;
    printf("\n--- Dump HEX (premiers %zu octets) ---\n", max_bytes);
    while (offset < max_bytes && (n = fread(buf, 1, 16, f)) > 0) {
        printf("%08zX  ", offset);
        for (size_t i = 0; i < 16; i++)
            if (i < n) printf("%02X ", buf[i]); else printf("   ");
        printf(" |");
        for (size_t i = 0; i < n; i++)
            printf("%c", (buf[i] >= 32 && buf[i] <= 126) ? buf[i] : '.');
        printf("|\n");
        offset += n;
    }
    printf("=======================================\n\n");
    fclose(f);
}

int main(int argc, char* argv[]) {
    char* bin_path = NULL;
    int binary_detail = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-exep") == 0 && i + 1 < argc) {
            bin_path = argv[++i];
        } else if (strcmp(argv[i], "-bd") == 0) {
            binary_detail = 1;
        }
    }

    if (!bin_path) {
        printf("Usage: ./logger -exep /chemin/vers/binaire [-bd]\n");
        return 1;
    }

    if (binary_detail) {
        print_elf_hex(bin_path, 256);
    }

    pid_t pid = fork();
    if (pid == 0) {
        // Processus enfant
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        char* args[] = { bin_path, NULL };
        execv(bin_path, args);
        perror("execv");
        exit(1);
    } else if (pid > 0) {
        // Processus parent (logger)
        int status;
        struct user_regs_struct regs;
        int in_syscall = 0;

        printf("[LOGGER] Attache au PID %d\n", pid);
        waitpid(pid, &status, 0);

        while (!WIFEXITED(status) && !WIFSIGNALED(status)) {
            ptrace(PTRACE_SYSCALL, pid, NULL, NULL);
            waitpid(pid, &status, 0);
            if (WIFEXITED(status)) break;

            ptrace(PTRACE_GETREGS, pid, NULL, &regs);
            if (!in_syscall) {
                #ifdef __x86_64__
                printf("[SYSCALL] Num: %llu | RDI: 0x%llx | RSI: 0x%llx | RDX: 0x%llx\n",
                       regs.orig_rax, regs.rdi, regs.rsi, regs.rdx);
                #endif
                in_syscall = 1;
            } else {
                #ifdef __x86_64__
                printf("   -> Retour RAX: %lld (0x%llx)\n", regs.rax, regs.rax);
                #endif
                in_syscall = 0;
            }
        }
        printf("[PROC] Processus termine.\n");
    } else {
        perror("fork");
        return 1;
    }
    return 0;
}
