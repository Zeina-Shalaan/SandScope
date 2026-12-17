/* sim4_debugger.c - SandScope harmless evasion simulator 4
 * Technique: Debugger check (ATT&CK T1622)
 * Calls IsDebuggerPresent() once. Sandbox suspected if it returns nonzero.
 * Read-only. Only file ever written: marker_sim4.txt (LOOKS_REAL path).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);
    BOOL debugged = IsDebuggerPresent();
    printf("CHECK debugger_present=%d\n", debugged ? 1 : 0);
    if (debugged && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0; /* stop and do nothing else */
    }
    printf("RESULT: LOOKS_REAL\n");
    FILE *f = fopen("marker_sim4.txt", "w");
    if (f) { fputs("sim4 continued\n", f); fclose(f); }
    return 0;
}
