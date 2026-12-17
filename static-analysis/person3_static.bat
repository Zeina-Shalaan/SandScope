@echo off
REM Person 3: static analysis (reads the sample, never runs it).
REM %1 = sample, %2 = output folder, %3 = optional --no-custom-rules
del /q "%~2\static.json" "%~2\static_findings.json" 2>nul
echo.
echo Running static analysis...
python C:\SandScope\tools\static-analysis\static_analyze.py "%~1" "%~2" --capa C:\SandScope\tools\capa\capa.exe %~3
if errorlevel 1 echo WARNING: Static analysis failed. >> "%~2\execution_metadata.txt"
exit /b 0