// phoenix-account-unlimit
//
// In-memory runtime patcher for Discord Phoenix (Sunbird).
//
// Removes the 5-account switcher limit and keeps 6+ accounts across restarts
// without modifying the executable on disk and without reading or modifying
// authentication tokens or accounts.json.
//
// Patch sites are located dynamically via built-in x86-64 AOB signatures (with
// optional overrides in phoenix_account_unlimit.ini next to this DLL). Every site
// is verified byte-for-byte before writing. If any required site fails to
// match uniquely, no partial patch is signaled as ready.

#include "patch_config.h"
#include "signatures.h"

#include <windows.h>

#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#define MH_STATIC
#include "MinHook.h"

using phxal::PatchDef;

namespace {

constexpr const wchar_t* kTargetModules[] = {L"Discord.exe", L"DiscordDevelopment.exe"};
constexpr const wchar_t* kLogName = L"phoenix-account-unlimit.log";
constexpr const wchar_t* kConfigName = L"phoenix_account_unlimit.ini";
constexpr const wchar_t* kDryRunEnv = L"PHXAL_DRY_RUN";
constexpr const wchar_t* kRestartExeEnv = L"PHXAL_RESTART_EXE";

// Exact GPUI Windows restart script embedded in Discord Phoenix (.rdata).
// Replaced in memory (same byte length, space-padded) so GPUI-initiated
// restarts relaunch through phxal.exe --launch.
constexpr char kOriginalRestartScript[] =
   "\n"
   "            $pidToWaitFor = $env:ZED_RESTART_PID\n"
   "            $exePath = $env:ZED_RESTART_EXECUTABLE\n"
   "            $argumentList = $env:ZED_RESTART_ARGUMENTS\n"
   "\n"
   "            [Environment]::SetEnvironmentVariable(\"ZED_RESTART_PID\", $null)\n"
   "            [Environment]::SetEnvironmentVariable(\"ZED_RESTART_EXECUTABLE\", $null)\n"
   "            [Environment]::SetEnvironmentVariable(\"ZED_RESTART_ARGUMENTS\", $null)\n"
   "\n"
   "            while ($true) {\n"
   "                $process = Get-Process -Id $pidToWaitFor -ErrorAction SilentlyContinue\n"
   "                if (-not $process) {\n"
   "                    if ([string]::IsNullOrEmpty($argumentList)) {\n"
   "                        Start-Process -FilePath $exePath\n"
   "                    } else {\n"
   "                        Start-Process -FilePath $exePath -ArgumentList $argumentList\n"
   "                    }\n"
   "                    break\n"
   "                }\n"
   "                Start-Sleep -Seconds 0.1\n"
   "            }\n"
   "            ";

constexpr char kPatchedRestartScriptPrefix[] =
   "$p = $env:ZED_RESTART_PID\n"
   "$e = $env:ZED_RESTART_EXECUTABLE\n"
   "$a = $env:ZED_RESTART_ARGUMENTS\n"
   "foreach ($n in 'PID','EXECUTABLE','ARGUMENTS') {\n"
   "    Remove-Item \"Env:ZED_RESTART_$n\" -ErrorAction SilentlyContinue\n"
   "}\n"
   "while (Get-Process -Id $p -ErrorAction SilentlyContinue) {\n"
   "    Start-Sleep -Seconds 0.1\n"
   "}\n"
   "$l = '";

constexpr char kPatchedRestartScriptSuffix[] =
   "'\n"
   "if (Test-Path -LiteralPath $l -PathType Leaf) {\n"
   "    $q = [char]34\n"
   "    $cmd = \"--launch $q$e$q\"\n"
   "    if ($a) { $cmd = \"$cmd -- $a\" }\n"
   "    Start-Process -FilePath $l -ArgumentList $cmd -WindowStyle Hidden\n"
   "} else {\n"
   "    $opts = @{}\n"
   "    if ($a) { $opts.ArgumentList = $a }\n"
   "    Start-Process -FilePath $e @opts\n"
   "}\n";

using CreateProcessWFn = BOOL(WINAPI*)(
   LPCWSTR,
   LPWSTR,
   LPSECURITY_ATTRIBUTES,
   LPSECURITY_ATTRIBUTES,
   BOOL,
   DWORD,
   LPVOID,
   LPCWSTR,
   LPSTARTUPINFOW,
   LPPROCESS_INFORMATION);

std::string gLogPath;
std::wstring gModuleDir;
std::vector<PatchDef> gApplied;
CRITICAL_SECTION gLock;
CreateProcessWFn gRealCreateProcessW = nullptr;
void* gCreateProcessTarget = nullptr;

void logV(const char* format, va_list args) {
   char body[2048];
   vsnprintf_s(body, sizeof(body), _TRUNCATE, format, args);

   SYSTEMTIME now;
   GetLocalTime(&now);
   char line[2304];
   _snprintf_s(
      line,
      sizeof(line),
      _TRUNCATE,
      "[%04u-%02u-%02u %02u:%02u:%02u] %s\r\n",
      now.wYear,
      now.wMonth,
      now.wDay,
      now.wHour,
      now.wMinute,
      now.wSecond,
      body);

   OutputDebugStringA(line);
   if (gLogPath.empty()) {
      return;
   }
   HANDLE file = CreateFileA(
      gLogPath.c_str(),
      FILE_APPEND_DATA,
      FILE_SHARE_READ | FILE_SHARE_WRITE,
      nullptr,
      OPEN_ALWAYS,
      FILE_ATTRIBUTE_NORMAL,
      nullptr);
   if (file == INVALID_HANDLE_VALUE) {
      return;
   }
   DWORD written = 0;
   WriteFile(file, line, static_cast<DWORD>(strlen(line)), &written, nullptr);
   CloseHandle(file);
}

void logLine(const char* format, ...) {
   va_list args;
   va_start(args, format);
   logV(format, args);
   va_end(args);
}

bool writeRegion(void* address, const std::vector<std::uint8_t>& bytes) {
   DWORD oldProtect = 0;
   if (!VirtualProtect(address, bytes.size(), PAGE_EXECUTE_READWRITE, &oldProtect)) {
      return false;
   }
   memcpy(address, bytes.data(), bytes.size());
   VirtualProtect(address, bytes.size(), oldProtect, &oldProtect);
   FlushInstructionCache(GetCurrentProcess(), address, bytes.size());
   return true;
}

bool resolvePatches(std::uint8_t* base, std::vector<PatchDef>& out) {
   out.clear();
   const std::wstring iniWide = gModuleDir + L"\\" + kConfigName;
   if (GetFileAttributesW(iniWide.c_str()) != INVALID_FILE_ATTRIBUTES) {
      out = phxal::loadConfig(phxal::narrow(iniWide));
      if (!out.empty()) {
         logLine("config: using %zu override patch(es) from phoenix_account_unlimit.ini", out.size());
         return true;
      }
   }

   const std::vector<phxal::ResolvedGroup> groups = phxal::resolveSignaturesInMemory(base);
   if (groups.empty()) {
      logLine("signatures: failed to inspect host PE sections");
      return false;
   }

   bool allResolved = true;
   for (const phxal::ResolvedGroup& group : groups) {
      const bool okOrig = (group.matchesOriginal == 1 && group.matchesPatched == 0);
      const bool okPatched = (group.matchesOriginal == 0 && group.matchesPatched == 1);
      if (!okOrig && !okPatched) {
         logLine(
            "signatures: %s failed (orig=%zu, patched=%zu)",
            group.groupName.c_str(),
            group.matchesOriginal,
            group.matchesPatched);
         allResolved = false;
         continue;
      }
      for (const PatchDef& p : group.patches) {
         out.push_back(p);
      }
   }
   return allResolved && !out.empty();
}

bool applyPatches() {
   HMODULE target = GetModuleHandleW(nullptr);
   if (target == nullptr) {
      logLine("no host module, nothing to do");
      return false;
   }
   auto* base = reinterpret_cast<std::uint8_t*>(target);

   std::vector<PatchDef> patches;
   if (!resolvePatches(base, patches)) {
      logLine("aborting: one or more required patch sites did not match uniquely");
      return false;
   }

   const bool dryRun = GetEnvironmentVariableW(kDryRunEnv, nullptr, 0) != 0;
   logLine(
      "target base %p, %zu patch(es), dry_run=%d",
      static_cast<void*>(base),
      patches.size(),
      dryRun ? 1 : 0);

   // Verify every target site before modifying any code.
   for (const PatchDef& patch : patches) {
      std::uint8_t* site = base + patch.rva;
      const size_t size = patch.expect.size();
      if (memcmp(site, patch.expect.data(), size) != 0 &&
          memcmp(site, patch.apply.data(), size) != 0) {
         logLine(
            "%s: mismatch at rva 0x%llX (got %s, expected %s); aborting all patches",
            patch.name.c_str(),
            patch.rva,
            phxal::hexBytes(site, size).c_str(),
            phxal::hexBytes(patch.expect.data(), size).c_str());
         return false;
      }
   }

   bool allOk = true;
   for (const PatchDef& patch : patches) {
      std::uint8_t* site = base + patch.rva;
      const size_t size = patch.expect.size();

      if (memcmp(site, patch.expect.data(), size) == 0) {
         if (dryRun) {
            logLine("%s: would patch %zu bytes at rva 0x%llX", patch.name.c_str(), size, patch.rva);
            continue;
         }
         if (!writeRegion(site, patch.apply)) {
            logLine("%s: VirtualProtect failed (%lu)", patch.name.c_str(), GetLastError());
            allOk = false;
            continue;
         }
         EnterCriticalSection(&gLock);
         gApplied.push_back(patch);
         LeaveCriticalSection(&gLock);
         logLine(
            "%s: patched %zu bytes at rva 0x%llX (%s -> %s)",
            patch.name.c_str(),
            size,
            patch.rva,
            phxal::hexBytes(patch.expect.data(), size).c_str(),
            phxal::hexBytes(patch.apply.data(), size).c_str());
         continue;
      }

      if (memcmp(site, patch.apply.data(), size) == 0) {
         logLine("%s: already patched at rva 0x%llX", patch.name.c_str(), patch.rva);
      }
   }
   return allOk;
}

std::wstring extractExecutablePath(LPCWSTR appName, LPCWSTR cmdLine) {
   if (appName != nullptr && *appName != L'\0') {
      return appName;
   }
   if (cmdLine == nullptr) {
      return {};
   }
   const wchar_t* p = cmdLine;
   while (*p == L' ' || *p == L'\t') {
      ++p;
   }
   if (*p == L'\0') {
      return {};
   }
   if (*p == L'"') {
      ++p;
      const wchar_t* start = p;
      while (*p != L'\0' && *p != L'"') {
         ++p;
      }
      return std::wstring(start, static_cast<size_t>(p - start));
   }
   const wchar_t* start = p;
   while (*p != L'\0' && *p != L' ' && *p != L'\t') {
      ++p;
   }
   return std::wstring(start, static_cast<size_t>(p - start));
}

bool isDiscordTarget(LPCWSTR appName, LPCWSTR cmdLine) {
   const std::wstring exePath = extractExecutablePath(appName, cmdLine);
   if (exePath.empty()) {
      return false;
   }
   const size_t sep = exePath.find_last_of(L"\\/");
   const wchar_t* baseName = sep == std::wstring::npos ? exePath.c_str() : exePath.c_str() + sep + 1;
   for (const wchar_t* name : kTargetModules) {
      if (_wcsicmp(baseName, name) == 0) {
         return true;
      }
   }
   return false;
}

bool injectChildProcess(HANDLE hProcess, DWORD pid) {
   const std::wstring dllPath = gModuleDir + L"\\phoenix-account-unlimit.dll";
   const size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
   void* remote = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
   if (remote == nullptr) {
      logLine("restart_hook: VirtualAllocEx failed (%lu) for pid %lu", GetLastError(), pid);
      return false;
   }
   if (!WriteProcessMemory(hProcess, remote, dllPath.c_str(), bytes, nullptr)) {
      logLine("restart_hook: WriteProcessMemory failed (%lu) for pid %lu", GetLastError(), pid);
      VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
      return false;
   }

   wchar_t readyName[64] = {};
   _snwprintf_s(readyName, _countof(readyName), _TRUNCATE, L"Local\\phxal_ready_%lu", pid);
   HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, readyName);

   HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
   auto loadLibrary =
      reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(kernel, "LoadLibraryW"));
   HANDLE thread = CreateRemoteThread(hProcess, nullptr, 0, loadLibrary, remote, 0, nullptr);
   bool ok = false;
   if (thread != nullptr) {
      WaitForSingleObject(thread, 15000);
      DWORD exitCode = 0;
      GetExitCodeThread(thread, &exitCode);
      ok = (exitCode != 0 && exitCode != 1);
      CloseHandle(thread);
   } else {
      logLine("restart_hook: CreateRemoteThread failed (%lu) for pid %lu", GetLastError(), pid);
   }
   VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);

   if (ok && readyEvent != nullptr) {
      WaitForSingleObject(readyEvent, 10000);
   }
   if (readyEvent != nullptr) {
      CloseHandle(readyEvent);
   }
   return ok;
}

BOOL WINAPI detourCreateProcessW(
   LPCWSTR lpApplicationName,
   LPWSTR lpCommandLine,
   LPSECURITY_ATTRIBUTES lpProcessAttributes,
   LPSECURITY_ATTRIBUTES lpThreadAttributes,
   BOOL bInheritHandles,
   DWORD dwCreationFlags,
   LPVOID lpEnvironment,
   LPCWSTR lpCurrentDirectory,
   LPSTARTUPINFOW lpStartupInfo,
   LPPROCESS_INFORMATION lpProcessInformation) {
   if (lpProcessInformation != nullptr && isDiscordTarget(lpApplicationName, lpCommandLine)) {
      const bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
      const BOOL ok = gRealCreateProcessW(
         lpApplicationName,
         lpCommandLine,
         lpProcessAttributes,
         lpThreadAttributes,
         bInheritHandles,
         dwCreationFlags | CREATE_SUSPENDED,
         lpEnvironment,
         lpCurrentDirectory,
         lpStartupInfo,
         lpProcessInformation);
      if (ok) {
         const bool injected =
            injectChildProcess(lpProcessInformation->hProcess, lpProcessInformation->dwProcessId);
         logLine(
            "restart_hook: propagated into child Discord pid %lu (ok=%d)",
            lpProcessInformation->dwProcessId,
            injected ? 1 : 0);
         if (!callerSuspended) {
            ResumeThread(lpProcessInformation->hThread);
         }
      }
      return ok;
   }

   return gRealCreateProcessW(
      lpApplicationName,
      lpCommandLine,
      lpProcessAttributes,
      lpThreadAttributes,
      bInheritHandles,
      dwCreationFlags,
      lpEnvironment,
      lpCurrentDirectory,
      lpStartupInfo,
      lpProcessInformation);
}

void installRestartHook() {
   if (GetEnvironmentVariableW(kDryRunEnv, nullptr, 0) != 0) {
      return;
   }
   const MH_STATUS init = MH_Initialize();
   if (init != MH_OK && init != MH_ERROR_ALREADY_INITIALIZED) {
      logLine("restart_hook: MH_Initialize failed (%d)", static_cast<int>(init));
      return;
   }
   const MH_STATUS created = MH_CreateHookApiEx(
      L"kernel32.dll",
      "CreateProcessW",
      reinterpret_cast<LPVOID>(&detourCreateProcessW),
      reinterpret_cast<LPVOID*>(&gRealCreateProcessW),
      &gCreateProcessTarget);
   if (created != MH_OK) {
      logLine(
         "restart_hook: MH_CreateHookApiEx(CreateProcessW) failed (%d)",
         static_cast<int>(created));
      return;
   }
   const MH_STATUS enabled = MH_EnableHook(gCreateProcessTarget);
   if (enabled != MH_OK) {
      logLine(
         "restart_hook: MH_EnableHook(CreateProcessW) failed (%d)", static_cast<int>(enabled));
      return;
   }
   logLine("restart_hook: hooked kernel32!CreateProcessW");
}

void patchRestartScript() {
   HMODULE target = GetModuleHandleW(nullptr);
   if (target == nullptr) {
      return;
   }
   auto* base = reinterpret_cast<std::uint8_t*>(target);
   const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
   if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
      return;
   }
   const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
   if (nt->Signature != IMAGE_NT_SIGNATURE) {
      return;
   }

   const std::wstring launcherPathW = gModuleDir + L"\\phxal.exe";
   SetEnvironmentVariableW(kRestartExeEnv, launcherPathW.c_str());

   std::string escapedLauncher;
   for (char c : phxal::narrow(launcherPathW)) {
      if (c == '\'') {
         escapedLauncher += "''";
      } else {
         escapedLauncher.push_back(c);
      }
   }
   const std::string scriptText =
      std::string(kPatchedRestartScriptPrefix) + escapedLauncher + kPatchedRestartScriptSuffix;

   constexpr size_t kOrigLen = sizeof(kOriginalRestartScript) - 1;
   if (scriptText.size() > kOrigLen) {
      logLine(
         "restart_script: skipped (launcher path too long: %zu > %zu)",
         scriptText.size(),
         kOrigLen);
      return;
   }
   std::vector<std::uint8_t> replacement(kOrigLen, static_cast<std::uint8_t>(' '));
   memcpy(replacement.data(), scriptText.data(), scriptText.size());

   const std::string_view needle(kOriginalRestartScript, kOrigLen);
   const std::string_view patchedNeedle(
      reinterpret_cast<const char*>(replacement.data()), kOrigLen);

   std::uint64_t foundRva = 0;
   size_t matches = 0;
   bool alreadyPatched = false;
   const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
   for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
      const DWORD ch = section->Characteristics;
      if ((ch & IMAGE_SCN_MEM_READ) == 0 || (ch & IMAGE_SCN_MEM_EXECUTE) != 0 ||
          (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
         continue;
      }
      const size_t span = section->Misc.VirtualSize != 0 ? section->Misc.VirtualSize
                                                         : section->SizeOfRawData;
      if (span < kOrigLen) {
         continue;
      }
      const std::string_view view(
         reinterpret_cast<const char*>(base + section->VirtualAddress), span);
      size_t pos = 0;
      while ((pos = view.find(needle, pos)) != std::string_view::npos) {
         foundRva = section->VirtualAddress + pos;
         ++matches;
         pos += kOrigLen;
      }
      if (!alreadyPatched && view.find(patchedNeedle) != std::string_view::npos) {
         alreadyPatched = true;
      }
   }

   if (alreadyPatched && matches == 0) {
      logLine("restart_script: already patched");
      return;
   }
   if (matches != 1) {
      logLine("restart_script: skipped (expected 1 match, found %zu)", matches);
      return;
   }

   if (GetEnvironmentVariableW(kDryRunEnv, nullptr, 0) != 0) {
      logLine("restart_script: would patch %zu bytes at rva 0x%llX", kOrigLen, foundRva);
      return;
   }

   if (!writeRegion(base + foundRva, replacement)) {
      logLine("restart_script: VirtualProtect failed (%lu)", GetLastError());
      return;
   }
   PatchDef def;
   def.name = "restart_script";
   def.rva = foundRva;
   def.expect.assign(
      reinterpret_cast<const std::uint8_t*>(kOriginalRestartScript),
      reinterpret_cast<const std::uint8_t*>(kOriginalRestartScript) + kOrigLen);
   def.apply = std::move(replacement);
   EnterCriticalSection(&gLock);
   gApplied.push_back(std::move(def));
   LeaveCriticalSection(&gLock);
   logLine("restart_script: patched %zu bytes at rva 0x%llX", kOrigLen, foundRva);
}

void signalEvent(const wchar_t* prefix) {
   wchar_t name[64] = {};
   _snwprintf_s(name, _countof(name), _TRUNCATE, L"%ls%lu", prefix, GetCurrentProcessId());
   HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
   if (event != nullptr) {
      SetEvent(event);
      CloseHandle(event);
   }
}

void worker() {
   gModuleDir = phxal::selfDirectory(reinterpret_cast<const void*>(&applyPatches));
   if (gModuleDir.empty()) {
      signalEvent(L"Local\\phxal_ready_");
      return;
   }
   gLogPath = phxal::narrow(gModuleDir) + "\\" + phxal::narrow(kLogName);
   logLine("phoenix-account-unlimit loaded (pid %lu)", GetCurrentProcessId());

   wchar_t mainPath[MAX_PATH] = {};
   GetModuleFileNameW(nullptr, mainPath, MAX_PATH);
   const wchar_t* mainName = wcsrchr(mainPath, L'\\');
   mainName = mainName == nullptr ? mainPath : mainName + 1;
   bool known = false;
   for (const wchar_t* candidate : kTargetModules) {
      if (_wcsicmp(mainName, candidate) == 0) {
         known = true;
         break;
      }
   }
   if (!known) {
      logLine("host is %ls, not a Phoenix client; nothing to patch", mainName);
      signalEvent(L"Local\\phxal_ready_");
      return;
   }
   logLine("host module %ls", mainName);

   const bool ok = applyPatches();
   if (ok) {
      patchRestartScript();
      installRestartHook();
      signalEvent(L"Local\\phxal_ok_");
   }
   signalEvent(L"Local\\phxal_ready_");
}

}  // namespace

extern "C" __declspec(dllexport) int Phxal_Restore() {
   int restored = 0;
   EnterCriticalSection(&gLock);
   HMODULE target = GetModuleHandleW(nullptr);
   if (target != nullptr) {
      for (const PatchDef& patch : gApplied) {
         auto* site = reinterpret_cast<std::uint8_t*>(target) + patch.rva;
         if (memcmp(site, patch.apply.data(), patch.apply.size()) != 0) {
            logLine("%s: site changed since patching, not restoring", patch.name.c_str());
            continue;
         }
         if (writeRegion(site, patch.expect)) {
            logLine("%s: restored original bytes at rva 0x%llX", patch.name.c_str(), patch.rva);
            ++restored;
         }
      }
      gApplied.clear();
   }
   if (gCreateProcessTarget != nullptr) {
      MH_DisableHook(gCreateProcessTarget);
      gCreateProcessTarget = nullptr;
   }
   LeaveCriticalSection(&gLock);
   return restored;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
   if (reason == DLL_PROCESS_ATTACH) {
      DisableThreadLibraryCalls(instance);
      InitializeCriticalSection(&gLock);
      HANDLE thread = CreateThread(
         nullptr,
         0,
         [](LPVOID) -> DWORD {
            worker();
            return 0;
         },
         nullptr,
         0,
         nullptr);
      if (thread != nullptr) {
         CloseHandle(thread);
      }
   } else if (reason == DLL_PROCESS_DETACH) {
      DeleteCriticalSection(&gLock);
   }
   return TRUE;
}
