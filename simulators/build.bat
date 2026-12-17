@echo off
REM Compiles all 6 SandScope simulators. Run from this folder: build.bat
REM Needs MSYS2 MinGW-w64 gcc on PATH. Do NOT run the .exe files on your own computer.
gcc -Wall sim1_hardware.c      -o sim1_hardware.exe      || goto fail
gcc -Wall sim2_vm_artifacts.c  -o sim2_vm_artifacts.exe  || goto fail
gcc -Wall sim3_mac_address.c   -o sim3_mac_address.exe -liphlpapi || goto fail
gcc -Wall sim4_debugger.c      -o sim4_debugger.exe      || goto fail
gcc -Wall sim5_timing.c        -o sim5_timing.exe        || goto fail
gcc -Wall sim6_user_activity.c -o sim6_user_activity.exe || goto fail
echo.
echo All 6 simulators built. SHA-256 hashes (for approval_manifest.json):
for %%f in (sim*.exe) do certutil -hashfile %%f SHA256 | findstr /v "hash CertUtil"
exit /b 0
:fail
echo BUILD FAILED
exit /b 1
