/* API probe: drives sbbroker.dll through SbxStartW/SbxWait/SbxClose.
 *
 *   apitest <netmain.exe> <probe dir> <elevated 0|1>
 *
 * Legs: allowed IPv4 connects, denied IPv4 fails, and (elevated only) a WFP
 * start without a system token fails closed. netmain's own output is inherited
 * and reaches the caller's stdout.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include "sbbroker.h"

typedef int(WINAPI *PSTART)(const SbxSpec *, SbxJob *, WCHAR *, UINT32);
typedef int(WINAPI *PWAIT)(const SbxJob *, UINT32 *, UINT32);
typedef void(WINAPI *PCLOSE)(SbxJob *);

static PSTART Start;
static PWAIT Wait;
static PCLOSE Close;
static WCHAR Err[512];
static int failures;

static void policy_file(WCHAR *out, size_t cap, const WCHAR *dir, int mode)
{
    swprintf(out, cap, L"%s\\policy-%d.txt", dir, mode);
    FILE *f = _wfopen(out, L"w");
    if (!f) {
        wprintf(L"RESULT FAIL policy=%ls\n", out);
        exit(2);
    }
    fwprintf(f, L"net default deny\n");
    if (mode == 0)
        fwprintf(f, L"net 1.1.1.1:443 allow\n");
    fwprintf(f, L"file %s\\* allow\n", dir);
    fclose(f);
}

static void fail(const WCHAR *what, int start, int wait, UINT32 code)
{
    wprintf(L"RESULT FAIL leg=%ls start=%d wait=%d code=%lu err=%ls\n", what, start, wait, code, Err);
    failures++;
}

static void leg(const WCHAR *app, const WCHAR *dir, int mode, int expect_ok)
{
    SbxSpec spec = {0};
    SbxJob job = {0};
    WCHAR pol[MAX_PATH];
    UINT32 code = 0;
    int rc, wr;

    policy_file(pol, MAX_PATH, dir, mode);
    spec.size = sizeof(spec);
    spec.level = SBX_LEVEL_LIMITED;
    spec.net = mode == 2 ? SBX_NET_WFP : SBX_NET_API;
    spec.app = app;
    spec.args = L"conn 1.1.1.1 443";
    spec.cwd = L"C:\\Windows\\System32";
    spec.policy = pol;
    spec.std_in = GetStdHandle(STD_INPUT_HANDLE);
    spec.std_out = GetStdHandle(STD_OUTPUT_HANDLE);
    spec.std_err = GetStdHandle(STD_ERROR_HANDLE);

    Err[0] = 0;
    rc = Start(&spec, &job, Err, 512);
    if (mode == 2) {
        if (rc != 0 && Err[0] && job.process == NULL) {
            wprintf(L"RESULT PASS leg=failclosed rc=%d err=%ls\n", rc, Err);
            return;
        }
        fail(L"failclosed", rc, -1, 0);
        return;
    }
    if (rc != 0) {
        fail(L"start", rc, -1, 0);
        return;
    }
    wr = Wait(&job, &code, 30000);
    Close(&job);
    if (wr == 0 && ((expect_ok && code == 0) || (!expect_ok && code != 0)))
        wprintf(L"RESULT PASS leg=%ls code=%lu\n", expect_ok ? L"allow" : L"deny", code);
    else
        fail(expect_ok ? L"allow" : L"deny", rc, wr, code);
}

int wmain(int argc, wchar_t **argv)
{
    WCHAR dll[MAX_PATH], *slash;
    HMODULE m;

    if (argc < 4) {
        wprintf(L"usage: apitest <netmain> <dir> <elevated 0|1>\n");
        return 2;
    }
    GetModuleFileNameW(NULL, dll, MAX_PATH);
    slash = wcsrchr(dll, L'\\');
    if (slash)
        wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - dll), L"sbbroker.dll");
    m = LoadLibraryW(dll);
    if (!m) {
        wprintf(L"RESULT FAIL load %ls err=%lu\n", dll, GetLastError());
        return 2;
    }
    Start = (PSTART)GetProcAddress(m, "SbxStartW");
    Wait = (PWAIT)GetProcAddress(m, "SbxWait");
    Close = (PCLOSE)GetProcAddress(m, "SbxClose");
    if (!Start || !Wait || !Close) {
        wprintf(L"RESULT FAIL exports\n");
        return 2;
    }

    leg(argv[1], argv[2], 0, 1); /* allowed IPv4 */
    leg(argv[1], argv[2], 1, 0); /* denied IPv4 */
    if (argv[3][0] == L'1')
        leg(argv[1], argv[2], 2, -1); /* WFP without a system token */

    if (failures)
        return 1;
    wprintf(L"RESULT PASS\n");
    return 0;
}
