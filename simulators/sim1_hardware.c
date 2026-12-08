/* sim1_hardware.c - SandScope harmless evasion simulator 1
 * Technique: Hardware check (ATT&CK T1497.001)
 * Reads CPU core count, total RAM and total size of C:\ .
 * Sandbox suspected if ANY of: cores < 4, RAM < 8 GB, disk < 100 GB.
 * Read-only. Only file ever written: marker_sim1.txt (LOOKS_REAL path).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* Thresholds (change here only, and update Part 7B) */
#define MIN_CORES   4
#define MIN_RAM_GB  8
#define MIN_DISK_GB 100

static void write_marker(void) {
    FILE *f = fopen("marker_sim1.txt", "w");
    if (f) { fputs("sim1 continued\n", f); fclose(f); }
}

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);
    int suspected = 0;
    const double GB = 1024.0 * 1024.0 * 1024.0;

    /* 1. CPU cores */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    unsigned cores = si.dwNumberOfProcessors;
    printf("CHECK cpu_cores=%u (limit %d)\n", cores, MIN_CORES);
    if (cores < MIN_CORES) suspected = 1;

    /* 2. Total RAM */
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        double ram_gb = ms.ullTotalPhys / GB;
        printf("CHECK ram_gb=%.1f (limit %d)\n", ram_gb, MIN_RAM_GB);
        if (ram_gb < MIN_RAM_GB) suspected = 1;
    } else {
        printf("CHECK ram_gb=unknown (call failed)\n");
    }

    /* 3. Total size of C:\ */
    ULARGE_INTEGER total;
    if (GetDiskFreeSpaceExA("C:\\", NULL, &total, NULL)) {
        double disk_gb = total.QuadPart / GB;
        printf("CHECK disk_gb=%.1f (limit %d)\n", disk_gb, MIN_DISK_GB);
        if (disk_gb < MIN_DISK_GB) suspected = 1;
    } else {
        printf("CHECK disk_gb=unknown (call failed)\n");
    }

    if (suspected && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0;               /* stop and do nothing else */
    }
    printf("RESULT: LOOKS_REAL\n");
    write_marker();
    return 0;
}
