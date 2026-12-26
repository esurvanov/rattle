@echo off
rem Copyright 2026 Open Rattle contributors
rem SPDX-License-Identifier: Apache-2.0
rem run.cmd FOLDER: runs the nine programs of src/, which build.sh wrote into FOLDER as NAME.exe, and prints for each
rem its standard output and error and its exit code, as `cmd` prints it. build.sh writes a tenth program there,
rem conditional_library.exe, and only reads its imports: it isn't run here. First run.cmd asks Windows whether each
rem function of the closed list is exported by its DLL (imports.txt, which build.sh wrote, and exports.ps1). The text,
rem with its carriage returns removed, is expected.txt.
setlocal enabledelayedexpansion
echo == exports
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0exports.ps1" "%~1\imports.txt"
echo exit=!errorlevel!
for %%p in (each_dll args std_use unused pointer table declared_unknown system library) do (
  echo == %%p
  "%~1\%%p.exe" 2>&1
  echo exit=!errorlevel!
)
