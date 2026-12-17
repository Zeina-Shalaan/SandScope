/* sim3_mac_address.c - SandScope harmless evasion simulator 3
 * Technique: MAC address prefix check (ATT&CK T1497.001)
 * Reads every adapter's MAC (GetAdaptersInfo), formats the first 3 bytes
 * as text like "00:0C:29" (upper case, %02X), and compares the TEXT with
 * known VM vendor prefixes. Comparing text keeps the prefixes as readable
 * strings that static analysis can find.
 * Compile: gcc sim3_mac_address.c -o sim3_mac_address.exe -liphlpapi
 * Read-only. Only file ever written: marker_sim3.txt (LOOKS_REAL path).
 */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *VM_PREFIXES[] = {
    "08:00:27",   /* VirtualBox */
    "00:05:69",   /* VMware */
    "00:0C:29",   /* VMware */
    "00:1C:14",   /* VMware */
    "00:50:56",   /* VMware */
};

static void write_marker(void) {
    FILE *f = fopen("marker_sim3.txt", "w");
    if (f) { fputs("sim3 continued\n", f); fclose(f); }
}

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);
    int suspected = 0;

    ULONG size = 16 * sizeof(IP_ADAPTER_INFO);
    IP_ADAPTER_INFO *info = (IP_ADAPTER_INFO *)malloc(size);
    if (!info) return 0;
    DWORD rc = GetAdaptersInfo(info, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {           /* buffer too small: retry */
        free(info);
        info = (IP_ADAPTER_INFO *)malloc(size);
        if (!info) return 0;
        rc = GetAdaptersInfo(info, &size);
    }

    if (rc != NO_ERROR) {
        printf("CHECK adapters=none (GetAdaptersInfo returned %lu)\n", (unsigned long)rc);
    } else {
        IP_ADAPTER_INFO *a;
        for (a = info; a != NULL; a = a->Next) {
            char prefix[9];
            size_t p;
            if (a->AddressLength < 3) continue;
            snprintf(prefix, sizeof(prefix), "%02X:%02X:%02X",
                     a->Address[0], a->Address[1], a->Address[2]);
            int vm = 0;
            for (p = 0; p < sizeof(VM_PREFIXES) / sizeof(VM_PREFIXES[0]); p++)
                if (strcmp(prefix, VM_PREFIXES[p]) == 0) vm = 1;
            printf("CHECK adapter \"%s\" mac_prefix=%s vm_prefix=%d\n",
                   a->Description, prefix, vm);
            if (vm) suspected = 1;
        }
    }
    free(info);

    if (suspected && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0;
    }
    printf("RESULT: LOOKS_REAL\n");
    write_marker();
    return 0;
}
