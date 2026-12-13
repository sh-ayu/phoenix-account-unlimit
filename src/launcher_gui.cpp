// phxal-launch - windowless GUI wrapper around `phxal.exe --launch`.
//
// Double-click or pin to Start/Taskbar to start Discord Phoenix with the
// account-limit patches active and no flashing console window. If preflight
// verification or injection fails (for example after a Discord update), a
// MessageBox explains why Discord was not started.

#include <windows.h>

#include <string>

namespace {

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

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int) {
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

   std::wstring cmd = L"\"" + phxal + L"\" --launch";
   if (lpCmdLine != nullptr && *lpCmdLine != L'\0') {
      cmd += L" -- ";
      cmd += lpCmdLine;
   }

   SECURITY_ATTRIBUTES sa{};
   sa.nLength = sizeof(sa);
   sa.bInheritHandle = TRUE;

   HANDLE readPipe = nullptr;
   HANDLE writePipe = nullptr;
   if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) {
      MessageBoxW(nullptr, L"CreatePipe failed.", L"phoenix-account-unlimit", MB_ICONERROR | MB_OK);
      return 1;
   }
   SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

   STARTUPINFOW si{};
   si.cb = sizeof(si);
   si.dwFlags = STARTF_USESTDHANDLES;
   si.hStdOutput = writePipe;
   si.hStdError = writePipe;
   si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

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
      MessageBoxW(nullptr, L"Failed to start phxal.exe.", L"phoenix-account-unlimit",
                  MB_ICONERROR | MB_OK);
      return 1;
   }

   std::string output;
   char buf[1024];
   DWORD read = 0;
   while (ReadFile(readPipe, buf, sizeof(buf), &read, nullptr) && read > 0) {
      output.append(buf, read);
   }
   CloseHandle(readPipe);

   WaitForSingleObject(pi.hProcess, 30000);
   DWORD exitCode = 1;
   GetExitCodeProcess(pi.hProcess, &exitCode);
   CloseHandle(pi.hThread);
   CloseHandle(pi.hProcess);

   if (exitCode != 0) {
      std::wstring msg =
         L"Discord Phoenix was not launched because patch verification or injection failed.\r\n"
         L"(This protects your 6th+ accounts from being logged out on an unpatched start.)\r\n\r\n";
      const std::wstring detail = utf8ToWide(output);
      if (!detail.empty()) {
         msg += detail;
      } else {
         msg += L"See phoenix-account-unlimit.log for details.";
      }
      MessageBoxW(nullptr, msg.c_str(), L"phoenix-account-unlimit", MB_ICONWARNING | MB_OK);
      return static_cast<int>(exitCode);
   }
   return 0;
}
