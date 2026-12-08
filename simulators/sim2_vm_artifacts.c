/* sim2_vm_artifacts.c - SandScope harmless evasion simulator 2
 * Technique: VM artifact check (ATT&CK T1497.001)
 * Looks up ALL 6 items (never stops at the first hit):
 *   2 registry keys (VirtualBox) and 4 driver files (2 VirtualBox, 2 VMware).
 * Sandbox suspected if ANY item exists.
 * Read-only. Only file ever written: marker_sim2.txt (LOOKS_REAL path).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* Registry key lookups in Windows are already case-insensitive,
   so VBOX__ matches however the real key is capitalised. */
static const char *REG_KEYS[] = {
    "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
    "HARDWARE\\ACPI\\DSDT\\VBOX__",
};
static const char *DRIVER_FILES[] = {
    "C:\\Windows\\System32\\drivers\\VBoxMouse.sys",
    "C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
    "C:\\Windows\\System32\\drivers\\vmmouse.sys",
    "C:\\Windows\\System32\\drivers\\vmhgfs.sys",
};

static int reg_key_exists(const char *path) {
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) == ERROR_SUCCESS) {
        RegCloseKey(key);
        return 1;
    }
    return 0;
}

static int file_exists(const char *path) {
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static void write_marker(void) {
    FILE *f = fopen("marker_sim2.txt", "w");
    if (f) { fputs("sim2 continued\n", f); fclose(f); }
}

int main(int argc, char *argv[]) {
    int force = (argc > 1 && strcmp(argv[1], "--force-continue") == 0);
    int found = 0;
    size_t i;

    for (i = 0; i < sizeof(REG_KEYS) / sizeof(REG_KEYS[0]); i++) {
        int hit = reg_key_exists(REG_KEYS[i]);
        printf("CHECK registry HKLM\\%s exists=%d\n", REG_KEYS[i], hit);
        found += hit;
    }
    for (i = 0; i < sizeof(DRIVER_FILES) / sizeof(DRIVER_FILES[0]); i++) {
        int hit = file_exists(DRIVER_FILES[i]);
        printf("CHECK file %s exists=%d\n", DRIVER_FILES[i], hit);
        found += hit;
    }
    printf("CHECK items_found=%d (limit 1)\n", found);

    if (found > 0 && !force) {
        printf("RESULT: SANDBOX_SUSPECTED\n");
        return 0;
    }
    printf("RESULT: LOOKS_REAL\n");
    write_marker();
    return 0;
}
