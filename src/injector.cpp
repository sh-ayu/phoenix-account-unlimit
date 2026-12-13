// phxal - standalone launcher, verifier, and injector for phoenix-account-unlimit.
//
//   phxal.exe --launch [Discord.exe] [--restart] [-- args...]
//   phxal.exe --verify [Discord.exe]
//   phxal.exe --list
//   phxal.exe [--attach] [--wait SEC] [--pid N]
//   phxal.exe --dll "C:\...\phoenix-account-unlimit.dll"
//
// Exit codes:
//   0 = success
//   1 = signature mismatch, verification failure, or injection error
//   2 = invalid arguments or missing files
//   3 = target Discord Phoenix is already running without phoenix-account-unlimit
//       (pass --restart or quit Discord from the system tray first)

#include "patch_config.h"
#include "signatures.h"

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr const wchar_t* kDefaultDll = L"phoenix-account-unlimit.dll";
constexpr const wchar_t* kConfigName = L"phoenix_account_unlimit.ini";
constexpr const wchar_t* kExeOverrideEnv = L"PHXAL_DISCORD_EXE";
constexpr int kExitAlreadyRunningUnpatched = 3;

constexpr const wchar_t* kTargetNames[] = {
   L"Discord.exe",
   L"DiscordDevelopment.exe",
   L"DiscordPTB.exe",
   L"DiscordCanary.exe",
};

void say(const wchar_t* format, ...) {
   wchar_t wideBuf[4096];
   va_list args;
   va_start(args, format);
   _vsnwprintf_s(wideBuf, _countof(wideBuf), _TRUNCATE, format, args);
   va_end(args);

   std::wstring line(wideBuf);
   line += L"\n";
   const std::string utf8 = phxal::narrow(line);
   HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
   if (out != nullptr && out != INVALID_HANDLE_VALUE) {
      DWORD mode = 0;
      if (GetConsoleMode(out, &mode)) {
         DWORD written = 0;
         WriteConsoleW(out, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
         return;
      }
      DWORD written = 0;
      WriteFile(out, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
      return;
   }
   fwrite(utf8.data(), 1, utf8.size(), stdout);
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

std::wstring parentDirectory(const std::wstring& path) {
   const size_t slash = path.find_last_of(L"\\/");
   if (slash == std::wstring::npos) {
      return {};
   }
   return path.substr(0, slash);
}

std::wstring baseNameOf(const std::wstring& path) {
   const size_t slash = path.find_last_of(L"\\/");
   return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool fileExists(const std::wstring& path) {
   const DWORD attr = GetFileAttributesW(path.c_str());
   return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool containsCaseInsensitive(const std::wstring& haystack, const wchar_t* needle) {
   std::wstring lowerH = haystack;
   std::wstring lowerN = needle;
   for (wchar_t& c : lowerH) {
      c = static_cast<wchar_t>(towlower(c));
   }
   for (wchar_t& c : lowerN) {
      c = static_cast<wchar_t>(towlower(c));
   }
   return lowerH.find(lowerN) != std::wstring::npos;
}

bool isPhoenixImagePath(const std::wstring& path) {
   return containsCaseInsensitive(path, L"\\DiscordPhoenix\\") ||
          containsCaseInsensitive(path, L"\\phoenix-");
}

std::vector<unsigned long> parseVersionNumbers(const std::wstring& text) {
   std::vector<unsigned long> parts;
   const wchar_t* p = text.c_str();
   while (*p != L'\0') {
      if (*p >= L'0' && *p <= L'9') {
         wchar_t* end = nullptr;
         parts.push_back(wcstoul(p, &end, 10));
         p = end;
      } else {
         ++p;
      }
   }
   return parts;
}

bool versionGreater(const std::wstring& a, const std::wstring& b) {
   const auto va = parseVersionNumbers(a);
   const auto vb = parseVersionNumbers(b);
   const size_t n = va.size() > vb.size() ? va.size() : vb.size();
   for (size_t i = 0; i < n; ++i) {
      const unsigned long pa = i < va.size() ? va[i] : 0;
      const unsigned long pb = i < vb.size() ? vb[i] : 0;
      if (pa != pb) {
         return pa > pb;
      }
   }
   return a > b;
}

std::wstring processImagePath(DWORD pid) {
   HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
   if (process == nullptr) {
      return {};
   }
   wchar_t path[1024] = {};
   DWORD size = _countof(path);
   std::wstring result;
   if (QueryFullProcessImageNameW(process, 0, path, &size)) {
      result.assign(path, size);
   }
   CloseHandle(process);
   return result;
}

std::vector<DWORD> findRunningByPath(const std::wstring& exePath) {
   std::vector<DWORD> pids;
   const std::wstring wantName = baseNameOf(exePath);
   HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
   if (snapshot == INVALID_HANDLE_VALUE) {
      return pids;
   }
   PROCESSENTRY32W entry{};
   entry.dwSize = sizeof(entry);
   if (Process32FirstW(snapshot, &entry)) {
      do {
         if (_wcsicmp(entry.szExeFile, wantName.c_str()) != 0) {
            continue;
         }
         const std::wstring full = processImagePath(entry.th32ProcessID);
         if (!full.empty() && _wcsicmp(full.c_str(), exePath.c_str()) == 0) {
            pids.push_back(entry.th32ProcessID);
         }
      } while (Process32NextW(snapshot, &entry));
   }
   CloseHandle(snapshot);
   return pids;
}

bool hasLoadedModule(DWORD pid, const std::wstring& moduleBaseName) {
   HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
   if (snapshot == INVALID_HANDLE_VALUE) {
      return false;
   }
   MODULEENTRY32W entry{};
   entry.dwSize = sizeof(entry);
   bool found = false;
   if (Module32FirstW(snapshot, &entry)) {
      do {
         if (_wcsicmp(entry.szModule, moduleBaseName.c_str()) == 0) {
            found = true;
            break;
         }
      } while (Module32NextW(snapshot, &entry));
   }
   CloseHandle(snapshot);
   return found;
}

void focusProcessWindow(DWORD pid) {
   struct FindCtx {
      DWORD pid;
      HWND found;
   } ctx{pid, nullptr};
   EnumWindows(
      [](HWND hwnd, LPARAM lp) -> BOOL {
         auto* c = reinterpret_cast<FindCtx*>(lp);
         DWORD wpid = 0;
         GetWindowThreadProcessId(hwnd, &wpid);
         if (wpid != c->pid) {
            return TRUE;
         }
         if (GetWindow(hwnd, GW_OWNER) != nullptr) {
            return TRUE;
         }
         if (GetWindowTextLengthW(hwnd) == 0) {
            return TRUE;
         }
         c->found = hwnd;
         return FALSE;
      },
      reinterpret_cast<LPARAM>(&ctx));
   if (ctx.found != nullptr) {
      ShowWindow(ctx.found, IsIconic(ctx.found) ? SW_RESTORE : SW_SHOW);
      SetForegroundWindow(ctx.found);
   }
}

struct PhoenixInstall {
   std::wstring channel;
   std::wstring exePath;
   bool hasAccountsJson = false;
   bool running = false;
   int priority = 0;
};

std::wstring newestPhoenixInChannel(const std::wstring& channelDir, const wchar_t* exeName) {
   const std::wstring pattern = channelDir + L"\\phoenix-*";
   WIN32_FIND_DATAW fd{};
   HANDLE find = FindFirstFileW(pattern.c_str(), &fd);
   if (find == INVALID_HANDLE_VALUE) {
      return {};
   }
   std::wstring bestDir;
   std::wstring bestExe;
   do {
      if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
         continue;
      }
      const std::wstring dirName = fd.cFileName;
      const std::wstring candidate = channelDir + L"\\" + dirName + L"\\" + exeName;
      if (!fileExists(candidate)) {
         continue;
      }
      if (bestDir.empty() || versionGreater(dirName, bestDir)) {
         bestDir = dirName;
         bestExe = candidate;
      }
   } while (FindNextFileW(find, &fd));
   FindClose(find);
   return bestExe;
}

std::vector<PhoenixInstall> discoverPhoenixInstalls() {
   std::vector<PhoenixInstall> out;
   wchar_t local[MAX_PATH] = {};
   const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
   if (length == 0 || length >= MAX_PATH) {
      return out;
   }
   const std::wstring root(local);

   struct ChannelSpec {
      const wchar_t* folder;
      const wchar_t* exe;
      const wchar_t* label;
      int priority;
   };
   const ChannelSpec channels[] = {
      {L"Discord", L"Discord.exe", L"Discord (Stable Phoenix)", 0},
      {L"DiscordPTB", L"DiscordPTB.exe", L"Discord PTB (Phoenix)", 2},
      {L"DiscordCanary", L"DiscordCanary.exe", L"Discord Canary (Phoenix)", 3},
      {L"DiscordDevelopment", L"DiscordDevelopment.exe", L"Discord Development (Phoenix)", 4},
   };

   for (const ChannelSpec& ch : channels) {
      const std::wstring dir = root + L"\\" + ch.folder;
      const std::wstring exe = newestPhoenixInChannel(dir, ch.exe);
      if (!exe.empty()) {
         PhoenixInstall item;
         item.channel = ch.label;
         item.exePath = exe;
         item.hasAccountsJson = fileExists(dir + L"\\accounts.json");
         item.running = !findRunningByPath(exe).empty();
         item.priority = ch.priority;
         out.push_back(std::move(item));
      }
   }

   // Standalone DiscordPhoenix channel (%LOCALAPPDATA%\DiscordPhoenix\app\)
   const std::wstring standaloneDir = root + L"\\DiscordPhoenix";
   const std::wstring appDir = standaloneDir + L"\\app";
   std::wstring standaloneExe;
   FILETIME bestTime{};
   for (const wchar_t* name : {L"Discord.exe", L"DiscordDevelopment.exe"}) {
      const std::wstring candidate = appDir + L"\\" + name;
      WIN32_FILE_ATTRIBUTE_DATA data{};
      if (GetFileAttributesExW(candidate.c_str(), GetFileExInfoStandard, &data) &&
          (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
         if (standaloneExe.empty() ||
             CompareFileTime(&data.ftLastWriteTime, &bestTime) > 0) {
            standaloneExe = candidate;
            bestTime = data.ftLastWriteTime;
         }
      }
   }
   if (!standaloneExe.empty()) {
      PhoenixInstall item;
      item.channel = L"DiscordPhoenix (Standalone)";
      item.exePath = standaloneExe;
      item.hasAccountsJson = fileExists(standaloneDir + L"\\accounts.json");
      item.running = !findRunningByPath(standaloneExe).empty();
      item.priority = 1;
      out.push_back(std::move(item));
   }

   std::sort(out.begin(), out.end(), [](const PhoenixInstall& a, const PhoenixInstall& b) {
      if (a.running != b.running) {
         return a.running > b.running;
      }
      if (a.hasAccountsJson != b.hasAccountsJson) {
         return a.hasAccountsJson > b.hasAccountsJson;
      }
      return a.priority < b.priority;
   });
   return out;
}

bool hasElectronOnlyDiscord() {
   wchar_t local[MAX_PATH] = {};
   const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
   if (length == 0 || length >= MAX_PATH) {
      return false;
   }
   for (const wchar_t* folder : {L"Discord", L"DiscordPTB", L"DiscordCanary"}) {
      const std::wstring pattern = std::wstring(local) + L"\\" + folder + L"\\app-*";
      WIN32_FIND_DATAW fd{};
      HANDLE find = FindFirstFileW(pattern.c_str(), &fd);
      if (find != INVALID_HANDLE_VALUE) {
         FindClose(find);
         return true;
      }
   }
   return false;
}

std::wstring defaultDiscordPath() {
   wchar_t envBuf[1024] = {};
   const DWORD envLen = GetEnvironmentVariableW(kExeOverrideEnv, envBuf, _countof(envBuf));
   if (envLen > 0 && envLen < _countof(envBuf)) {
      return std::wstring(envBuf, envLen);
   }
   const auto installs = discoverPhoenixInstalls();
   if (!installs.empty()) {
      return installs.front().exePath;
   }
   return {};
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

DWORD findPhoenixClient(const std::wstring& explicitName) {
   HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
   if (snapshot == INVALID_HANDLE_VALUE) {
      return 0;
   }
   DWORD found = 0;
   PROCESSENTRY32W entry{};
   entry.dwSize = sizeof(entry);
   if (Process32FirstW(snapshot, &entry)) {
      do {
         bool nameMatch = false;
         if (!explicitName.empty()) {
            nameMatch = (_wcsicmp(entry.szExeFile, explicitName.c_str()) == 0);
         } else {
            for (const wchar_t* candidate : kTargetNames) {
               if (_wcsicmp(entry.szExeFile, candidate) == 0) {
                  nameMatch = true;
                  break;
               }
            }
         }
         if (!nameMatch) {
            continue;
         }
         const std::wstring path = processImagePath(entry.th32ProcessID);
         if (isPhoenixImagePath(path)) {
            found = entry.th32ProcessID;
            break;
         }
      } while (Process32NextW(snapshot, &entry));
   }
   CloseHandle(snapshot);
   return found;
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

bool terminatePids(const std::vector<DWORD>& pids) {
   std::vector<HANDLE> handles;
   for (DWORD pid : pids) {
      HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
      if (h != nullptr) {
         TerminateProcess(h, 0);
         handles.push_back(h);
      }
   }
   bool allExited = true;
   for (HANDLE h : handles) {
      if (WaitForSingleObject(h, 5000) != WAIT_OBJECT_0) {
         allExited = false;
      }
      CloseHandle(h);
   }
   Sleep(300);
   return allExited;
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
   if (fileExists(configPath)) {
      patches = phxal::loadConfig(configPath);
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
   return parentDirectory(dllFull) + L"\\" + kConfigName;
}

void explainMissingPhoenix() {
   say(L"Discord Phoenix executable was not found.");
   if (hasElectronOnlyDiscord()) {
      say(L"Only the classic Electron Discord (app-1.0.*) was detected.");
      say(L"This tool only supports Discord Phoenix (phoenix-2.0.* / DiscordPhoenix).");
   } else {
      say(L"Install Discord Phoenix first, or pass the path explicitly:");
      say(L"  phxal.exe --launch \"C:\\path\\to\\Discord.exe\"");
   }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
   std::wstring targetName;
   std::wstring dllPath = selfDirectory() + L"\\" + kDefaultDll;
   DWORD explicitPid = 0;
   DWORD waitSeconds = 0;
   bool launchMode = false;
   bool verifyMode = false;
   bool listMode = false;
   bool restartIfRunning = false;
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
      } else if (arg == L"--restart") {
         restartIfRunning = true;
      } else if (arg == L"--list") {
         listMode = true;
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
         say(L"usage: phxal [--launch [Discord.exe] [--restart] [-- args...] | "
             L"--verify [Discord.exe] | --list | --attach | --pid N] [--wait SEC] [--dll path]");
         return 0;
      } else {
         say(L"unknown argument: %ls", arg.c_str());
         return 2;
      }
   }

   if (listMode) {
      const auto installs = discoverPhoenixInstalls();
      if (installs.empty()) {
         explainMissingPhoenix();
         return 2;
      }
      for (size_t i = 0; i < installs.size(); ++i) {
         const auto& it = installs[i];
         say(L"[%zu]%ls %ls -> %ls%ls%ls",
             i,
             i == 0 ? L" (default)" : L"",
             it.channel.c_str(),
             it.exePath.c_str(),
             it.running ? L" [running]" : L"",
             it.hasAccountsJson ? L" [profile]" : L"");
      }
      return 0;
   }

   const std::wstring configPath = configPathBesideDll(dllPath);

   if (verifyMode) {
      const std::wstring image = verifyPath.empty() ? defaultDiscordPath() : verifyPath;
      if (image.empty()) {
         explainMissingPhoenix();
         return 2;
      }
      return verifyImage(image, configPath, false);
   }

   if (!fileExists(dllPath)) {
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
      if (launchPath.empty()) {
         explainMissingPhoenix();
         return 2;
      }
      if (!fileExists(launchPath)) {
         say(L"Discord Phoenix executable not found: %ls", launchPath.c_str());
         return 2;
      }

      // Check whether this Discord Phoenix executable is already running.
      // A second Discord instance hands off to the running one and exits, so
      // launching while an unpatched instance is open (including in the system
      // tray) would leave the user on the unpatched instance.
      const std::vector<DWORD> running = findRunningByPath(launchPath);
      if (!running.empty()) {
         const std::wstring dllBase = baseNameOf(dllPath);
         DWORD patchedPid = 0;
         for (DWORD pid : running) {
            if (hasLoadedModule(pid, dllBase)) {
               patchedPid = pid;
               break;
            }
         }
         if (patchedPid != 0 && !restartIfRunning) {
            say(L"Discord Phoenix is already running with phoenix-account-unlimit active (pid %lu).",
                patchedPid);
            focusProcessWindow(patchedPid);
            return 0;
         }
         if (!restartIfRunning) {
            say(L"Discord Phoenix is already running without phoenix-account-unlimit (pid %lu).",
                running.front());
            say(L"Quit Discord completely (including the system tray) and launch again, or pass --restart.");
            return kExitAlreadyRunningUnpatched;
         }
         say(L"stopping %zu running Discord Phoenix process(es) before relaunch...", running.size());
         if (!terminatePids(running)) {
            say(L"warning: one or more running Discord processes did not exit in time");
         }
      }

      // Fail-safe preflight check: refuse to launch an unpatched client if a
      // Phoenix update broke any signature (otherwise startup sync drops 6th+ accounts).
      const int vrc = verifyImage(launchPath, configPath, true);
      if (vrc != 0) {
         say(L"aborting launch to protect extra accounts (Discord Phoenix may have updated).");
         say(L"run `phxal.exe --verify \"%ls\"` for details.", launchPath.c_str());
         return vrc;
      }

      STARTUPINFOW startup{};
      startup.cb = sizeof(startup);
      std::wstring command = L"\"" + launchPath + L"\"";
      if (!launchArgs.empty()) {
         command += L" " + launchArgs;
      }
      const std::wstring workDir = parentDirectory(launchPath);
      if (!CreateProcessW(
             launchPath.c_str(),
             command.data(),
             nullptr,
             nullptr,
             FALSE,
             CREATE_SUSPENDED,
             nullptr,
             workDir.empty() ? nullptr : workDir.c_str(),
             &startup,
             &launched)) {
         say(L"CreateProcessW failed: %lu", GetLastError());
         return 1;
      }
      explicitPid = launched.dwProcessId;
      say(L"launched %ls (pid %lu), injecting", launchPath.c_str(), explicitPid);
   }

   if (explicitPid == 0) {
      const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(waitSeconds) * 1000ULL;
      do {
         explicitPid = findPhoenixClient(targetName);
         if (explicitPid != 0) {
            break;
         }
         if (GetTickCount64() >= deadline) {
            say(L"no running Discord Phoenix process found");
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
         const DWORD waited = WaitForSingleObject(readyEvent, 15000);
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
