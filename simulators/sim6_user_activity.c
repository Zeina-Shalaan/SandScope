/* sim6_user_activity.c - SandScope harmless evasion simulator 6
 * Technique: User activity check (ATT&CK T1497.002)
 * 1. Reads the mouse position (GetCursorPos), waits 10 s, reads it again.
 * 2. Counts regular files in %APPDATA%\Microsoft\Windows\Recent
 *    (FindFirstFileA), skipping ".", ".." and subfolders.
 * Sandbox suspected if the mouse did not move OR fewer than 5 recent files.
 * Takes 10 seconds to run.
 * Read-only. Only file ever written: marker_sim6.txt (LOOKS_REAL path).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define WAIT_MS          10000
#define MIN_RECENT_FILES 5

static int count_recent_files(void) {
    char appdata[MAX_PATH];
    char pattern[MAX_PATH + 64];
    WIN32_FIND_DATAA fd;
    int count = 0;

    DWORD n = GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata));
    if (n == 0 || n >= sizeof(appdata)) return -1;
    snprintf(pattern, sizeof(pattern), "%s\\Microsoft\\Windows\\Recent\\*", appdata);

    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue; /* ., .., subfolders */
        count++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return count;
}

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);
    int suspected = 0;
    POINT p1 = {0, 0}, p2 = {0, 0};

    GetCursorPos(&p1);
    Sleep(WAIT_MS);
    GetCursorPos(&p2);
    int moved = (p1.x != p2.x || p1.y != p2.y);
    printf("CHECK mouse_moved=%d (from %ld,%ld to %ld,%ld)\n",
           moved, p1.x, p1.y, p2.x, p2.y);
    if (!moved) suspected = 1;

    int recent = count_recent_files();
    printf("CHECK recent_files=%d (limit %d)\n", recent, MIN_RECENT_FILES);
    if (recent < MIN_RECENT_FILES) suspected = 1;   /* -1 (unreadable) also counts */

    if (suspected && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0;
    }
    printf("RESULT: LOOKS_REAL\n");
    FILE *f = fopen("marker_sim6.txt", "w");
    if (f) { fputs("sim6 continued\n", f); fclose(f); }
    return 0;
}
