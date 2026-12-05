/* sbbroker: launch a process in the broker's isolation.
 *
 * The DLL is self-contained: SbxStartW starts sbbroker.exe with the spec and
 * returns only after every gate passed (policy, WFP when requested). A failed
 * start leaves nothing running and reports the reason in `err`.
 *
 *   SbxJob job = {0}; WCHAR err[512];
 *   int rc = SbxStartW(&spec, &job, err, 512);
 *   if (rc == 0) { SbxWait(&job, &code, 0); SbxClose(&job); }
 */
#pragma once
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef SBBROKER_EXPORTS
#define SBX_API __declspec(dllexport)
#else
#define SBX_API __declspec(dllimport)
#endif

/* token levels */
#define SBX_LEVEL_UNTRUSTED   0
#define SBX_LEVEL_RESTRICTED  1
#define SBX_LEVEL_LIMITED     2
#define SBX_LEVEL_INTERACTIVE 3
#define SBX_LEVEL_NONE        4

/* network enforcement; WFP and BOTH need an elevated broker */
#define SBX_NET_OFF  0
#define SBX_NET_API  1
#define SBX_NET_WFP  2
#define SBX_NET_BOTH 3

typedef struct SbxSpec {
    UINT32 size;        /* sizeof(SbxSpec); larger is fine */
    UINT32 level;       /* SBX_LEVEL_* */
    UINT32 net;         /* SBX_NET_* */
    UINT32 flags;       /* reserved, 0 */
    const WCHAR *app;   /* image, required */
    const WCHAR *args;  /* argument tail, optional */
    const WCHAR *cwd;   /* optional; defaults to the broker's cwd */
    const WCHAR *policy;/* policy file, optional (broker default otherwise) */
    HANDLE std_in;      /* optional inherited standard handles: all three or none */
    HANDLE std_out;
    HANDLE std_err;
} SbxSpec;

typedef struct SbxJob {
    HANDLE process;     /* waitable; owned by the job */
    UINT32 pid;
    WCHAR dir[260];     /* job directory, removed by SbxClose */
} SbxJob;

/* 0 on success (job is filled), else a Win32 error code and `err` text.
 * Handles in the job may be used from any thread. */
SBX_API int WINAPI SbxStartW(const SbxSpec *spec, SbxJob *job, WCHAR *err, UINT32 err_cap);

/* Waits for the job's root process (ms == 0 waits forever). Returns 0 and
 * stores the exit code, 258 on timeout (WAIT_TIMEOUT), or a Win32 error. */
SBX_API int WINAPI SbxWait(const SbxJob *job, UINT32 *code, UINT32 ms);

/* Closes the job and removes its directory. The broker reaps the tree. */
SBX_API void WINAPI SbxClose(SbxJob *job);

#ifdef __cplusplus
}
#endif
