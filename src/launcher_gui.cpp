// phxal-launch - windowless GUI wrapper around `phxal.exe --launch`.
//
// Double-click or pin to Start/Taskbar to start Discord Phoenix with the
// account-limit patches active and no flashing console window.
//
// - If Discord Phoenix is already running without phoenix-account-unlimit
//   (exit code 3), prompts to restart it with the patch active.
// - If an explicit .exe path is passed (e.g. via shortcut or drag-and-drop),
//   launches that specific Phoenix executable.
// - If preflight verification or injection fails, shows a clear MessageBox
//   explaining why Discord was not started.

#include <windows.h>
#include <shellapi.h>

#include <string>

namespace {

constexpr DWORD kExitAlreadyRunningUnpatched = 3;

std::wstring selfDirectory() {
   wchar_t path[MAX_PATH] = {};
   const DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
   if (len == 0 || len == MAX_PATH) {
      return {};
   }
   wchar_t* slash = wcsrchr(path, L'\\');
   if (slash == nullptr) {
      return {};
   }
   *slash = L'\0';
   return path;
}

std::wstring utf8ToWide(const std::string& text) {
   if (text.empty()) {
      return {};
   }
   const int need = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                        nullptr, 0);
   if (need <= 0) {
      return {};
   }
   std::wstring out(static_cast<size_t>(need), L'\0');
   MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), need);
   return out;
}

bool endsWithExe(const std::wstring& s) {
   if (s.size() < 4) {
      return false;
   }
   return _wcsicmp(s.c_str() + s.size() - 4, L".exe") == 0;
}

std::wstring quoteArg(const std::wstring& arg) {
   const bool needQuote = arg.empty() || arg.find_first_of(L" \t\"") != std::wstring::npos;
   if (!needQuote) {
      return arg;
   }
   return L"\"" + arg + L"\"";
}

struct RunResult {
   bool started = false;
   DWORD exitCode = 1;
   std::string output;
};

RunResult runPhxal(const std::wstring& phxal, const std::wstring& dir, const std::wstring& args) {
   RunResult res;

   SECURITY_ATTRIBUTES sa{};
   sa.nLength = sizeof(sa);
   sa.bInheritHandle = TRUE;

   HANDLE readPipe = nullptr;
   HANDLE writePipe = nullptr;
   if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) {
      return res;
   }
   SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

   STARTUPINFOW si{};
   si.cb = sizeof(si);
   si.dwFlags = STARTF_USESTDHANDLES;
   si.hStdOutput = writePipe;
   si.hStdError = writePipe;
   si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

   std::wstring cmd = L"\"" + phxal + L"\" " + args;
   PROCESS_INFORMATION pi{};
   const BOOL created = CreateProcessW(
      phxal.c_str(),
      cmd.data(),
      nullptr,
      nullptr,
      TRUE,
      CREATE_NO_WINDOW,
      nullptr,
      dir.c_str(),
      &si,
      &pi);

   CloseHandle(writePipe);

   if (!created) {
      CloseHandle(readPipe);
      return res;
   }

   res.started = true;
   char buf[1024];
   DWORD read = 0;
   while (ReadFile(readPipe, buf, sizeof(buf), &read, nullptr) && read > 0) {
      res.output.append(buf, read);
   }
   CloseHandle(readPipe);

   WaitForSingleObject(pi.hProcess, 30000);
   GetExitCodeProcess(pi.hProcess, &res.exitCode);
   CloseHandle(pi.hThread);
   CloseHandle(pi.hProcess);
   return res;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
   const std::wstring dir = selfDirectory();
   if (dir.empty()) {
      MessageBoxW(nullptr, L"Could not resolve launcher directory.", L"phoenix-account-unlimit",
                  MB_ICONERROR | MB_OK);
      return 2;
   }

   const std::wstring phxal = dir + L"\\phxal.exe";
   if (GetFileAttributesW(phxal.c_str()) == INVALID_FILE_ATTRIBUTES) {
      MessageBoxW(nullptr, L"phxal.exe was not found next to phxal-launch.exe.",
                  L"phoenix-account-unlimit", MB_ICONERROR | MB_OK);
      return 2;
   }

   int argc = 0;
   LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
   std::wstring explicitExe;
   bool passRestart = false;
   std::wstring passthroughArgs;
   if (argv != nullptr) {
      for (int i = 1; i < argc; ++i) {
         const std::wstring a = argv[i];
         if (i == 1 && endsWithExe(a)) {
            explicitExe = a;
            continue;
         }
         if (a == L"--restart") {
            passRestart = true;
            continue;
         }
         if (!passthroughArgs.empty()) {
            passthroughArgs.push_back(L' ');
         }
         passthroughArgs += quoteArg(a);
      }
      LocalFree(argv);
   }

   auto buildArgs = [&](bool withRestart) -> std::wstring {
      std::wstring args = L"--launch";
      if (!explicitExe.empty()) {
         args += L" " + quoteArg(explicitExe);
      }
      if (withRestart) {
         args += L" --restart";
      }
      if (!passthroughArgs.empty()) {
         args += L" -- " + passthroughArgs;
      }
      return args;
   };

   RunResult res = runPhxal(phxal, dir, buildArgs(passRestart));
   if (!res.started) {
      MessageBoxW(nullptr, L"Failed to start phxal.exe.", L"phoenix-account-unlimit",
                  MB_ICONERROR | MB_OK);
      return 1;
   }

   if (res.exitCode == kExitAlreadyRunningUnpatched && !passRestart) {
      const int choice = MessageBoxW(
         nullptr,
         L"Discord Phoenix is already running without phoenix-account-unlimit "
         L"(it may be minimized in the system tray).\r\n\r\n"
         L"Restart Discord with phoenix-account-unlimit enabled?\r\n"
         L"(Any active voice call will be disconnected.)",
         L"phoenix-account-unlimit",
         MB_ICONQUESTION | MB_YESNO);
      if (choice != IDYES) {
         return 0;
      }
      res = runPhxal(phxal, dir, buildArgs(true));
      if (!res.started) {
         MessageBoxW(nullptr, L"Failed to restart phxal.exe.", L"phoenix-account-unlimit",
                     MB_ICONERROR | MB_OK);
         return 1;
      }
   }

   if (res.exitCode != 0) {
      std::wstring msg =
         L"Discord Phoenix was not launched because patch verification or injection failed.\r\n"
         L"(This protects your 6th+ accounts from being logged out on an unpatched start.)\r\n\r\n";
      const std::wstring detail = utf8ToWide(res.output);
      if (!detail.empty()) {
         msg += detail;
      } else {
         msg += L"See phoenix-account-unlimit.log for details.";
      }
      MessageBoxW(nullptr, msg.c_str(), L"phoenix-account-unlimit", MB_ICONWARNING | MB_OK);
      return static_cast<int>(res.exitCode);
   }
   return 0;
}
