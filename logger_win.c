#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

void print_hex_dump(const char* filepath, size_t max_bytes) {
    FILE* f = fopen(filepath, "rb");
    if (!f) {
        printf("[ERREUR] Impossible d'ouvrir le binaire pour le dump HEX.\n");
        return;
    }

    unsigned char buffer[16];
    size_t offset = 0;
    size_t bytes_read;

    printf("\n=== DETAILS BINAIRE (PE / HEX) : %s ===\n", filepath);

    // Vérification rapide de l'en-tête DOS / PE
    IMAGE_DOS_HEADER dos;
    if (fread(&dos, sizeof(dos), 1, f) == 1 && dos.e_magic == 0x5A4D) {
        printf("[INFO] Signature DOS (MZ) valide. Offset en-tete PE: 0x%lX\n", dos.e_lfanew);
        fseek(f, dos.e_lfanew, SEEK_SET);
        DWORD pe_sig = 0;
        IMAGE_FILE_HEADER fh;
        if (fread(&pe_sig, sizeof(DWORD), 1, f) == 1 && pe_sig == 0x00004550) {
            fread(&fh, sizeof(IMAGE_FILE_HEADER), 1, f);
            printf("[INFO] Signature PE valide.\n");
            printf("[INFO] Architecture Machine: 0x%X (%s)\n", fh.Machine,
                   fh.Machine == 0x8664 ? "x64 (AMD64)" :
                   fh.Machine == 0x014C ? "x86 (i386)" : "Autre");
            printf("[INFO] Nombre de sections: %d\n", fh.NumberOfSections);
        }
    }

    fseek(f, 0, SEEK_SET);
    printf("\n--- Dump HEX (premiers %zu octets) ---\n", max_bytes);
    while (offset < max_bytes && (bytes_read = fread(buffer, 1, 16, f)) > 0) {
        printf("%08zX  ", offset);
        for (size_t i = 0; i < 16; i++) {
            if (i < bytes_read) printf("%02X ", buffer[i]);
            else printf("   ");
        }
        printf(" |");
        for (size_t i = 0; i < bytes_read; i++) {
            unsigned char c = buffer[i];
            printf("%c", (c >= 32 && c <= 126) ? c : '.');
        }
        printf("|\n");
        offset += bytes_read;
    }
    printf("======================================\n\n");
    fclose(f);
}

int main(int argc, char* argv[]) {
    char* exe_path = NULL;
    int binary_detail = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-exep") == 0 && i + 1 < argc) {
            exe_path = argv[++i];
        } else if (strcmp(argv[i], "-bd") == 0) {
            binary_detail = 1;
        }
    }

    if (!exe_path) {
        printf("Usage: logger.exe -exep <chemin\\vers\\app.exe> [-bd]\n");
        return 1;
    }

    if (binary_detail) {
        print_hex_dump(exe_path, 256); // Affiche les 256 premiers octets
    }

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };

    printf("[LOGGER] Lancement et attachement a : %s\n", exe_path);

    if (!CreateProcessA(NULL, exe_path, NULL, NULL, FALSE,
                        DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE,
                        NULL, NULL, &si, &pi)) {
        printf("[ERREUR] Echec de CreateProcess (Code: %lu)\n", GetLastError());
        return 1;
    }

    DEBUG_EVENT dbg;
    int running = 1;

    while (running) {
        if (!WaitForDebugEvent(&dbg, INFINITE)) break;

        DWORD continue_status = DBG_CONTINUE;

        switch (dbg.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT:
                printf("[PROC] Processus cree (PID: %lu, Base: 0x%p)\n",
                       dbg.dwProcessId, dbg.u.CreateProcessInfo.lpBaseOfImage);
                if (dbg.u.CreateProcessInfo.hFile)
                    CloseHandle(dbg.u.CreateProcessInfo.hFile);
                break;

            case CREATE_THREAD_DEBUG_EVENT:
                printf("[THREAD] Nouveau thread cree (TID: %lu, Start: 0x%p)\n",
                       dbg.dwThreadId, dbg.u.CreateThread.lpStartAddress);
                break;

            case EXIT_THREAD_DEBUG_EVENT:
                printf("[THREAD] Thread termine (TID: %lu, Code: %lu)\n",
                       dbg.dwThreadId, dbg.u.ExitThread.dwExitCode);
                break;

            case LOAD_DLL_DEBUG_EVENT: {
                char dll_name[MAX_PATH] = "Inconnue";
                if (dbg.u.LoadDll.hFile) {
                    GetFinalPathNameByHandleA(dbg.u.LoadDll.hFile, dll_name, MAX_PATH, FILE_NAME_NORMALIZED);
                    CloseHandle(dbg.u.LoadDll.hFile);
                }
                printf("[DLL LOAD] Base: 0x%p | %s\n", dbg.u.LoadDll.lpBaseOfDll, dll_name);
                break;
            }

            case UNLOAD_DLL_DEBUG_EVENT:
                printf("[DLL UNLOAD] Base: 0x%p\n", dbg.u.UnloadDll.lpBaseOfDll);
                break;

            case EXCEPTION_DEBUG_EVENT:
                printf("[EXCEPTION] Code: 0x%08lX a l'adresse 0x%p\n",
                       dbg.u.Exception.ExceptionRecord.ExceptionCode,
                       dbg.u.Exception.ExceptionRecord.ExceptionAddress);
                if (dbg.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT) {
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
                break;

            case OUTPUT_DEBUG_STRING_EVENT:
                printf("[DEBUG STR] Message envoye par l'application (longueur: %d)\n",
                       dbg.u.DebugString.nDebugStringLength);
                break;

            case EXIT_PROCESS_DEBUG_EVENT:
                printf("[PROC] Processus termine (Code de sortie: %lu)\n",
                       dbg.u.ExitProcess.dwExitCode);
                running = 0;
                break;
        }

        ContinueDebugEvent(dbg.dwProcessId, dbg.dwThreadId, continue_status);
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return 0;
}
