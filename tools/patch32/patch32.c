// Patches the import table of a suspended 32-bit (WOW64) child from a 32-bit
// host. A 64-bit Detours refuses a 32-bit image ("can't detour a 32-bit process
// with 64-bit code"), and Detours' own import relocator is the proven routine,
// so the broker runs this helper instead of re-implementing it.
//
//   sbxpatch32.exe <pid> <image-base-hex> <dll-path>
//
// Exit 0 on success; stdout carries detail either way.
#include <windows.h>
#include <detours.h>
#include <stdio.h>
#include <stdlib.h>

static FILE *L;
static void step(const char *what, DWORD err)
{
    if (L == NULL) {
        L = fopen("C:\\Users\\synopses0130\\AppData\\Local\\SandboxBroker\\work\\patch32.log", "a");
        if (L == NULL) return;
    }
    fprintf(L, "%lu %s err=%lu\n", GetCurrentProcessId(), what, err);
    fflush(L);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        printf("usage: sbxpatch32 <pid> <image-hex> <dll>\n");
        return 2;
    }
    DWORD pid = (DWORD)strtoul(argv[1], NULL, 10);
    ULONG_PTR image = (ULONG_PTR)_strtoui64(argv[2], NULL, 16);
    const char *dlls[1];
    dlls[0] = argv[3];

    step("start", 0);
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    step("opened", GetLastError());
    if (h == NULL) {
        printf("OpenProcess(%lu)=%lu\n", pid, GetLastError());
        return 3;
    }
    step("before-detour", 0);
    BOOL ok = DetourUpdateProcessWithDllEx(h, (HMODULE)image, TRUE, dlls, 1);
    step("after-detour", GetLastError());
    printf("DetourUpdateProcessWithDllEx ok=%d err=%lu\n", ok, ok ? 0 : GetLastError());
    CloseHandle(h);
    return ok ? 0 : 1;
}
