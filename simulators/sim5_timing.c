/* sim5_timing.c - SandScope harmless evasion simulator 5
 * Technique: Timing / long sleep check (ATT&CK T1497.003)
 * Reads GetTickCount64(), sleeps 60 s, reads it again.
 * Sandbox suspected if elapsed < 55,000 ms (the sandbox skipped the sleep).
 * Takes 60 seconds to run.
 * Read-only. Only file ever written: marker_sim5.txt (LOOKS_REAL path).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define SLEEP_MS       60000
#define MIN_ELAPSED_MS 55000

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);

    ULONGLONG before = GetTickCount64();
    Sleep(SLEEP_MS);
    ULONGLONG after = GetTickCount64();
    unsigned long long elapsed = (unsigned long long)(after - before);

    printf("CHECK elapsed_ms=%llu (limit %d)\n", elapsed, MIN_ELAPSED_MS);

    if (elapsed < MIN_ELAPSED_MS && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0;
    }
    printf("RESULT: LOOKS_REAL\n");
    FILE *f = fopen("marker_sim5.txt", "w");
    if (f) { fputs("sim5 continued\n", f); fclose(f); }
    return 0;
}
