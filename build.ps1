# phoenix-account-unlimit build script
#
# Builds standalone binaries with Visual Studio Build Tools (MSVC cl.exe):
#   dist\phoenix-account-unlimit.dll  (in-memory patcher + restart propagation)
#   dist\phxal.exe                  (CLI verifier / launcher / injector)
#   dist\phxal-launch.exe           (windowless GUI launcher for shortcuts)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $root 'src'
$dist = Join-Path $root 'dist'
$obj = Join-Path $root 'build'
$mh = Join-Path $root 'third_party\minhook'
New-Item -ItemType Directory -Force $dist, $obj | Out-Null

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found. Install Visual Studio Build Tools with the C++ workload."
}
$install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $install) {
    throw "Visual Studio C++ tools not found."
}
$vcvars = Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    throw "vcvars64.bat not found at $vcvars"
}

$dll = Join-Path $dist 'phoenix-account-unlimit.dll'
$exe = Join-Path $dist 'phxal.exe'
$gui = Join-Path $dist 'phxal-launch.exe'
$mhInc = Join-Path $mh 'include'
$mhSrc = Join-Path $mh 'src'
$mhObjs = @(
    (Join-Path $obj 'mh_buffer.obj'),
    (Join-Path $obj 'mh_hook.obj'),
    (Join-Path $obj 'mh_trampoline.obj'),
    (Join-Path $obj 'mh_hde64.obj')
)

$batch = @"
@echo off
call "$vcvars" >nul
cl /nologo /c /O2 /MT /W3 /I"$mhInc" /I"$mhSrc" /I"$mhSrc\hde" /Fo"$($mhObjs[0])" "$mhSrc\buffer.c" || exit /b 1
cl /nologo /c /O2 /MT /W3 /I"$mhInc" /I"$mhSrc" /I"$mhSrc\hde" /Fo"$($mhObjs[1])" "$mhSrc\hook.c" || exit /b 1
cl /nologo /c /O2 /MT /W3 /I"$mhInc" /I"$mhSrc" /I"$mhSrc\hde" /Fo"$($mhObjs[2])" "$mhSrc\trampoline.c" || exit /b 1
cl /nologo /c /O2 /MT /W3 /I"$mhInc" /I"$mhSrc" /I"$mhSrc\hde" /Fo"$($mhObjs[3])" "$mhSrc\hde\hde64.c" || exit /b 1
cl /nologo /c /std:c++20 /EHsc /O2 /MT /W4 /I"$mhInc" /Fo"$obj\dll.obj" "$src\dll.cpp" || exit /b 1
link /nologo /DLL /OUT:"$dll" /IMPLIB:"$obj\dll.lib" "$obj\dll.obj" "$($mhObjs[0])" "$($mhObjs[1])" "$($mhObjs[2])" "$($mhObjs[3])" user32.lib || exit /b 1
cl /nologo /std:c++20 /EHsc /O2 /MT /W4 "$src\injector.cpp" /Fo:"$obj\injector.obj" /Fe:"$exe" advapi32.lib user32.lib || exit /b 1
cl /nologo /std:c++20 /EHsc /O2 /MT /W4 "$src\launcher_gui.cpp" /Fo:"$obj\launcher_gui.obj" /Fe:"$gui" user32.lib shell32.lib /link /SUBSYSTEM:WINDOWS || exit /b 1
exit /b 0
"@

$batchPath = Join-Path $obj 'build.cmd'
Set-Content -Path $batchPath -Value $batch -Encoding ASCII
& cmd.exe /c $batchPath
if ($LASTEXITCODE -ne 0) {
    throw "build failed with exit code $LASTEXITCODE"
}

Write-Host "built:"
Get-ChildItem $dist | Select-Object Name, Length | Format-Table -AutoSize
