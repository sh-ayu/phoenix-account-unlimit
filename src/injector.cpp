// phxal - standalone launcher, verifier, and injector for phoenix-account-unlimit.
//
//   phxal.exe --launch [Discord.exe] [-- args...]   verify signatures, launch & inject (recommended)
//   phxal.exe --verify [Discord.exe]                verify signatures on disk without modifying anything
//   phxal.exe [--attach] [--wait SEC] [--pid N]     inject into an already-running Discord Phoenix
//   phxal.exe --dll "C:\...\phoenix-account-unlimit.dll"

#include "patch_config.h"
#include "signatures.h"

#include <windows.h>
#include <tlhelp32.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr const wchar_t* kDefaultDll = L"phoenix-account-unlimit.dll";
constexpr const wchar_t* kConfigName = L"phoenix_account_unlimit.ini";

void say(const wchar_t* format, ...) {
   va_list args;
   va_start(args, format);
   vwprintf(format, args);
   va_end(args);
   wprintf(L"\n");
}

std::wstring selfDirectory() {
   wchar_t path[MAX_PATH] = {};
   const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
   if (length == 0 || length == MAX_PATH) {
      return {};
   }
   wchar_t* slash = wcsrchr(path, L'\\');
   if (slash == nullptr) {
      return {};
   }
   *slash = L'\0';
   return path;
}

std::wstring defaultDiscordPath() {
   wchar_t local[MAX_PATH] = {};
   const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
   if (length == 0 || length >= MAX_PATH) {
      return {};
   }
   const std::wstring base = std::wstring(local) + L"\\DiscordPhoenix\\app\\";
   for (const wchar_t* name : {L"DiscordDevelopment.exe", L"Discord.exe"}) {
      const std::wstring candidate = base + name;
      if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
         return candidate;
      }
   }
   return base + L"DiscordDevelopment.exe";
}

bool enableDebugPrivilege() {
   HANDLE token = nullptr;
   if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
      return false;
   }
   LUID luid{};
   bool ok = LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid) != FALSE;
   if (ok) {
      TOKEN_PRIVILEGES privileges{};
      privileges.PrivilegeCount = 1;
      privileges.Privileges[0].Luid = luid;
      privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
      ok = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr) !=
           FALSE;
   }
   CloseHandle(token);
   return ok;
}

std::wstring processImagePath(DWORD pid) {
   HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
   if (process == nullptr) {
      return {};
   }
   wchar_t path[MAX_PATH] = {};
   DWORD size = MAX_PATH;
   std::wstring result;
   if (QueryFullProcessImageNameW(process, 0, path, &size)) {
      result.assign(path, size);
   }
   CloseHandle(process);
   return result;
}

DWORD findPhoenixClient(const std::wstring& explicitName) {
   const wchar_t* candidates[] = {L"DiscordDevelopment.exe", L"Discord.exe"};
   DWORD fallback = 0;
   for (const wchar_t* name : candidates) {
      if (!explicitName.empty() && _wcsicmp(explicitName.c_str(), name) != 0) {
         continue;
      }
      HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
      if (snapshot == INVALID_HANDLE_VALUE) {
         continue;
      }
      PROCESSENTRY32W entry{};
      entry.dwSize = sizeof(entry);
      if (Process32FirstW(snapshot, &entry)) {
         do {
            if (_wcsicmp(entry.szExeFile, name) != 0) {
               continue;
            }
            const std::wstring path = processImagePath(entry.th32ProcessID);
            if (path.find(L"\\DiscordPhoenix\\") != std::wstring::npos) {
               CloseHandle(snapshot);
               return entry.th32ProcessID;
            }
            if (fallback == 0) {
               fallback = entry.th32ProcessID;
            }
         } while (Process32NextW(snapshot, &entry));
      }
      CloseHandle(snapshot);
   }
   return fallback;
}

void* writeRemoteString(HANDLE process, const std::wstring& text) {
   const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
   void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
   if (remote == nullptr) {
      return nullptr;
   }
   if (!WriteProcessMemory(process, remote, text.c_str(), bytes, nullptr)) {
      VirtualFreeEx(process, remote, 0, MEM_RELEASE);
      return nullptr;
   }
   return remote;
}

bool inject(DWORD pid, const std::wstring& dllPath) {
   HANDLE process = OpenProcess(
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
         PROCESS_VM_WRITE | PROCESS_VM_READ,
      FALSE,
      pid);
   if (process == nullptr) {
      say(L"OpenProcess(%lu) failed: %lu", pid, GetLastError());
      return false;
   }

   bool ok = false;
   void* remote = writeRemoteString(process, dllPath);
   if (remote == nullptr) {
      say(L"WriteProcessMemory failed: %lu", GetLastError());
   } else {
      HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
      auto loadLibrary =
         reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(kernel, "LoadLibraryW"));
      HANDLE thread = CreateRemoteThread(process, nullptr, 0, loadLibrary, remote, 0, nullptr);
      if (thread == nullptr) {
         say(L"CreateRemoteThread failed: %lu", GetLastError());
      } else {
         WaitForSingleObject(thread, 15000);
         DWORD exitCode = 0;
         GetExitCodeThread(thread, &exitCode);
         if (exitCode == 0 || exitCode == 1) {
            say(L"LoadLibraryW in the target returned %lu (injection failed)", exitCode);
         } else {
            ok = true;
         }
         CloseHandle(thread);
      }
      VirtualFreeEx(process, remote, 0, MEM_RELEASE);
   }
   CloseHandle(process);
   return ok;
}

bool rvaToOffset(
   const std::vector<char>& image,
   std::uint64_t rva,
   std::uint32_t& out,
   size_t& length) {
   const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data());
   const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
   const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
   for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
      const std::uint64_t start = section->VirtualAddress;
      const std::uint64_t span = section->Misc.VirtualSize > section->SizeOfRawData
                                    ? section->Misc.VirtualSize
                                    : section->SizeOfRawData;
      if (rva >= start && rva < start + span) {
         out = section->PointerToRawData + static_cast<std::uint32_t>(rva - start);
         length = section->PointerToRawData + section->SizeOfRawData > out
                     ? section->PointerToRawData + section->SizeOfRawData - out
                     : 0;
         return true;
      }
   }
   return false;
}

// Checks every patch against the PE image on disk (built-in AOB signatures, or
// phoenix_account_unlimit.ini overrides when present). Safe: nothing is written.
int verifyImage(const std::wstring& exePath, const std::wstring& configPath, bool quietOnOk) {
   std::ifstream file(exePath, std::ios::binary | std::ios::ate);
   if (!file) {
      say(L"cannot open %ls", exePath.c_str());
      return 2;
   }
   const std::streamoff fileSize = file.tellg();
   if (fileSize < static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
      say(L"%ls is too small to be a PE image", exePath.c_str());
      return 2;
   }
   file.seekg(0, std::ios::beg);
   std::vector<char> image(static_cast<size_t>(fileSize));
   if (!file.read(image.data(), fileSize)) {
      say(L"failed to read %ls", exePath.c_str());
      return 2;
   }
   const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data());
   if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
       static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image.size()) {
      say(L"%ls is not a PE image", exePath.c_str());
      return 2;
   }
   const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
   if (nt->Signature != IMAGE_NT_SIGNATURE ||
       nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
      say(L"%ls is not a 64-bit PE image", exePath.c_str());
      return 2;
   }

   std::vector<phxal::PatchDef> patches;
   bool fromIni = false;
   if (GetFileAttributesW(configPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
      patches = phxal::loadConfig(phxal::narrow(configPath));
      fromIni = !patches.empty();
   }

   if (!quietOnOk) {
      say(L"image: %ls (image base 0x%llX, mode: %ls)",
          exePath.c_str(),
          nt->OptionalHeader.ImageBase,
          fromIni ? L"ini override" : L"dynamic signatures");
   }

   int failures = 0;
   if (!fromIni) {
      const std::vector<phxal::ResolvedGroup> groups = phxal::resolveSignaturesOnDisk(image);
      if (groups.empty()) {
         say(L"FAIL  no executable sections found in %ls", exePath.c_str());
         return 1;
      }
      for (const phxal::ResolvedGroup& group : groups) {
         if (group.matchesOriginal != 1 || group.matchesPatched != 0) {
            say(L"FAIL  %hs: expected 1 signature match, found %zu (patched=%zu)",
                group.groupName.c_str(),
                group.matchesOriginal,
                group.matchesPatched);
            ++failures;
            continue;
         }
         for (const phxal::PatchDef& p : group.patches) {
            patches.push_back(p);
         }
      }
   }

   for (const phxal::PatchDef& patch : patches) {
      std::uint32_t offset = 0;
      size_t room = 0;
      const size_t size = patch.expect.size();
      if (!rvaToOffset(image, patch.rva, offset, room) || room < size) {
         say(L"FAIL  %hs: rva 0x%llX is outside the image", patch.name.c_str(), patch.rva);
         ++failures;
         continue;
      }
      const auto* site = reinterpret_cast<const unsigned char*>(image.data() + offset);
      if (memcmp(site, patch.expect.data(), size) == 0) {
         if (!quietOnOk) {
            say(L"ok    %hs: rva 0x%llX, %zu bytes match", patch.name.c_str(), patch.rva, size);
         }
      } else if (memcmp(site, patch.apply.data(), size) == 0) {
         if (!quietOnOk) {
            say(L"note  %hs: rva 0x%llX already holds the patched bytes",
                patch.name.c_str(),
                patch.rva);
         }
      } else {
         say(L"FAIL  %hs: rva 0x%llX holds %hs, expected %hs",
             patch.name.c_str(),
             patch.rva,
             phxal::hexBytes(site, size).c_str(),
             phxal::hexBytes(patch.expect.data(), size).c_str());
         ++failures;
      }
   }

   if (failures != 0) {
      say(L"verify: %d patch(es) do not match this Discord Phoenix build", failures);
      return 1;
   }
   if (!quietOnOk) {
      say(L"verify: all %zu patch(es) apply to this build", patches.size());
   }
   return 0;
}

std::wstring configPathBesideDll(const std::wstring& dllPath) {
   wchar_t dllFull[MAX_PATH] = {};
   GetFullPathNameW(dllPath.c_str(), MAX_PATH, dllFull, nullptr);
   std::wstring dir = dllFull;
   const size_t slash = dir.find_last_of(L'\\');
   if (slash != std::wstring::npos) {
      dir.resize(slash);
   }
   return dir + L"\\" + kConfigName;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
   std::wstring targetName;
   std::wstring dllPath = selfDirectory() + L"\\" + kDefaultDll;
   DWORD explicitPid = 0;
   DWORD waitSeconds = 0;
   bool launchMode = false;
   bool verifyMode = false;
   std::wstring launchPath;
   std::wstring launchArgs;
   std::wstring verifyPath;

   for (int i = 1; i < argc; ++i) {
      const std::wstring arg = argv[i];
      const bool hasNext = i + 1 < argc;
      if (arg == L"--") {
         for (int j = i + 1; j < argc; ++j) {
            if (!launchArgs.empty()) {
               launchArgs.push_back(L' ');
            }
            const std::wstring piece = argv[j];
            const bool needQuote =
               piece.empty() || piece.find_first_of(L" \t\"") != std::wstring::npos;
            if (needQuote) {
               launchArgs.push_back(L'"');
               launchArgs += piece;
               launchArgs.push_back(L'"');
            } else {
               launchArgs += piece;
            }
         }
         break;
      } else if (arg == L"--pid" && hasNext) {
         explicitPid = static_cast<DWORD>(wcstoul(argv[++i], nullptr, 10));
      } else if (arg == L"--wait" && hasNext) {
         waitSeconds = static_cast<DWORD>(wcstoul(argv[++i], nullptr, 10));
      } else if (arg == L"--dll" && hasNext) {
         dllPath = argv[++i];
      } else if (arg == L"--name" && hasNext) {
         targetName = argv[++i];
      } else if (arg == L"--attach") {
         // Explicit attach mode (default when neither --launch nor --verify is set).
      } else if (arg == L"--launch") {
         launchMode = true;
         if (hasNext && argv[i + 1][0] != L'-') {
            launchPath = argv[++i];
         }
      } else if (arg == L"--verify") {
         verifyMode = true;
         if (hasNext && argv[i + 1][0] != L'-') {
            verifyPath = argv[++i];
         }
      } else if (arg == L"--help" || arg == L"-h") {
         say(L"usage: phxal [--launch [Discord.exe] [-- args...] | --verify [Discord.exe] | "
             L"--attach | --pid N] [--wait SEC] [--dll path]");
         return 0;
      } else {
         say(L"unknown argument: %ls", arg.c_str());
         return 2;
      }
   }

   const std::wstring configPath = configPathBesideDll(dllPath);

   if (verifyMode) {
      const std::wstring image = verifyPath.empty() ? defaultDiscordPath() : verifyPath;
      if (image.empty()) {
         say(L"cannot resolve Discord Phoenix path; pass it explicitly");
         return 2;
      }
      return verifyImage(image, configPath, false);
   }

   if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
      say(L"dll not found: %ls", dllPath.c_str());
      return 2;
   }

   if (!enableDebugPrivilege()) {
      say(L"warning: could not enable SeDebugPrivilege (continuing)");
   }

   PROCESS_INFORMATION launched{};
   if (launchMode) {
      if (launchPath.empty()) {
         launchPath = defaultDiscordPath();
      }
      if (launchPath.empty() || GetFileAttributesW(launchPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
         say(L"Discord Phoenix executable not found: %ls", launchPath.c_str());
         return 2;
      }

      // Fail-safe preflight check: refuse to launch an unpatched client if a
      // Phoenix update broke any signature (otherwise startup sync drops 6th+ accounts).
      const int vrc = verifyImage(launchPath, configPath, true);
      if (vrc != 0) {
         say(L"aborting launch to protect extra accounts (Discord Phoenix may have updated).");
         say(L"run `phxal.exe --verify` for details.");
         return vrc;
      }

      STARTUPINFOW startup{};
      startup.cb = sizeof(startup);
      std::wstring command = L"\"" + launchPath + L"\"";
      if (!launchArgs.empty()) {
         command += L" " + launchArgs;
      }
      if (!CreateProcessW(
             launchPath.c_str(),
             command.data(),
             nullptr,
             nullptr,
             FALSE,
             CREATE_SUSPENDED,
             nullptr,
             nullptr,
             &startup,
             &launched)) {
         say(L"CreateProcessW failed: %lu", GetLastError());
         return 1;
      }
      explicitPid = launched.dwProcessId;
      say(L"launched pid %lu, injecting", explicitPid);
   }

   if (explicitPid == 0) {
      const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(waitSeconds) * 1000ULL;
      do {
         explicitPid = findPhoenixClient(targetName);
         if (explicitPid != 0) {
            break;
         }
         if (GetTickCount64() >= deadline) {
            say(L"no Phoenix client process found (looked for DiscordDevelopment.exe / Discord.exe)");
            return 1;
         }
         Sleep(500);
      } while (true);
   }

   HANDLE readyEvent = nullptr;
   HANDLE okEvent = nullptr;
   if (launched.hProcess != nullptr) {
      wchar_t readyName[64] = {};
      wchar_t okName[64] = {};
      _snwprintf_s(readyName, _countof(readyName), _TRUNCATE, L"Local\\phxal_ready_%lu", explicitPid);
      _snwprintf_s(okName, _countof(okName), _TRUNCATE, L"Local\\phxal_ok_%lu", explicitPid);
      readyEvent = CreateEventW(nullptr, TRUE, FALSE, readyName);
      okEvent = CreateEventW(nullptr, TRUE, FALSE, okName);
   }

   say(L"injecting %ls into pid %lu", dllPath.c_str(), explicitPid);
   bool ok = inject(explicitPid, dllPath);

   if (launched.hProcess != nullptr) {
      if (ok && readyEvent != nullptr) {
         const DWORD waited = WaitForSingleObject(readyEvent, 10000);
         if (waited != WAIT_OBJECT_0) {
            say(L"error: timed out waiting for patch worker (code %lu); terminating child", waited);
            ok = false;
         } else if (okEvent != nullptr && WaitForSingleObject(okEvent, 0) != WAIT_OBJECT_0) {
            say(L"error: patch worker reported failure (see phoenix-account-unlimit.log); terminating child");
            ok = false;
         }
      }
      if (ok) {
         ResumeThread(launched.hThread);
      } else {
         TerminateProcess(launched.hProcess, 1);
      }
      CloseHandle(launched.hThread);
      CloseHandle(launched.hProcess);
   }
   if (readyEvent != nullptr) {
      CloseHandle(readyEvent);
   }
   if (okEvent != nullptr) {
      CloseHandle(okEvent);
   }

   if (!ok) {
      return 1;
   }
   say(L"done. see phoenix-account-unlimit.log next to the DLL");
   return 0;
}
