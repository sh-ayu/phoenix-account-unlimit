// Shared config model for the DLL and the CLI.
//
// The file format is deliberately tiny: `[patch.<name>]` sections holding
// `rva`, `expect` and `apply` (hex bytes, same length), plus `enabled=0|1`.

#pragma once

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace phxal {

struct PatchDef {
   std::string name;
   std::uint64_t rva = 0;
   std::vector<std::uint8_t> expect;
   std::vector<std::uint8_t> apply;
   bool enabled = true;
};

inline std::string trim(const std::string& in) {
   size_t begin = 0;
   size_t end = in.size();
   auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
   while (begin < end && space(in[begin])) {
      ++begin;
   }
   while (end > begin && space(in[end - 1])) {
      --end;
   }
   return in.substr(begin, end - begin);
}

inline bool parseBytes(const std::string& text, std::vector<std::uint8_t>& out) {
   out.clear();
   std::string token;
   for (size_t i = 0; i <= text.size(); ++i) {
      const char c = i < text.size() ? text[i] : ' ';
      const bool separator = c == ' ' || c == '\t' || c == ',' || c == '-';
      if (!separator) {
         token.push_back(c);
         continue;
      }
      if (token.empty()) {
         continue;
      }
      unsigned value = 0;
      if (sscanf_s(token.c_str(), "%x", &value) != 1 || value > 0xFF) {
         return false;
      }
      out.push_back(static_cast<std::uint8_t>(value));
      token.clear();
   }
   return !out.empty();
}

inline bool parseRva(const std::string& text, std::uint64_t& out) {
   const char* start = text.c_str();
   if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
      start += 2;
   }
   unsigned long long value = 0;
   if (sscanf_s(start, "%llx", &value) != 1) {
      return false;
   }
   out = static_cast<std::uint64_t>(value);
   return true;
}

inline std::string hexBytes(const std::uint8_t* bytes, size_t count) {
   std::string out;
   char cell[4];
   for (size_t i = 0; i < count; ++i) {
      _snprintf_s(cell, sizeof(cell), _TRUNCATE, "%02X", bytes[i]);
      if (i != 0) {
         out.push_back(' ');
      }
      out += cell;
   }
   return out;
}

inline std::vector<PatchDef> loadConfigFromFile(FILE* file) {
   std::vector<PatchDef> patches;
   if (file == nullptr) {
      return patches;
   }

   PatchDef current;
   bool haveSection = false;
   char line[1024];
   auto flush = [&]() {
      if (!haveSection) {
         return;
      }
      const bool usable = current.rva != 0 && !current.expect.empty() &&
                          !current.apply.empty() && current.apply.size() == current.expect.size();
      if (usable && current.enabled) {
         patches.push_back(current);
      }
      current = PatchDef{};
      haveSection = false;
   };

   while (fgets(line, sizeof(line), file) != nullptr) {
      std::string text = trim(line);
      if (text.empty() || text[0] == ';' || text[0] == '#') {
         continue;
      }
      if (text.front() == '[' && text.back() == ']') {
         flush();
         const std::string section = text.substr(1, text.size() - 2);
         if (section.rfind("patch.", 0) == 0) {
            current.name = section.substr(6);
            haveSection = true;
         }
         continue;
      }
      const size_t eq = text.find('=');
      if (eq == std::string::npos) {
         continue;
      }
      const std::string key = trim(text.substr(0, eq));
      const std::string value = trim(text.substr(eq + 1));
      if (!haveSection) {
         continue;
      }
      if (key == "enabled") {
         current.enabled = !(value == "0" || value == "false" || value == "off");
      } else if (key == "rva") {
         parseRva(value, current.rva);
      } else if (key == "expect") {
         parseBytes(value, current.expect);
      } else if (key == "apply") {
         parseBytes(value, current.apply);
      }
   }
   flush();
   fclose(file);
   return patches;
}

inline std::vector<PatchDef> loadConfig(const std::wstring& path) {
   FILE* file = nullptr;
   if (_wfopen_s(&file, path.c_str(), L"rb") != 0 || file == nullptr) {
      return {};
   }
   return loadConfigFromFile(file);
}

inline std::vector<PatchDef> loadConfig(const std::string& path) {
   FILE* file = nullptr;
   if (fopen_s(&file, path.c_str(), "rb") != 0 || file == nullptr) {
      return {};
   }
   return loadConfigFromFile(file);
}

inline std::wstring selfDirectory(const void* anchor) {
   HMODULE self = nullptr;
   if (!GetModuleHandleExW(
          GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
          reinterpret_cast<LPCWSTR>(anchor),
          &self)) {
      return {};
   }
   wchar_t path[MAX_PATH] = {};
   if (GetModuleFileNameW(self, path, MAX_PATH) == 0) {
      return {};
   }
   wchar_t* slash = wcsrchr(path, L'\\');
   if (slash == nullptr) {
      return {};
   }
   *slash = L'\0';
   return path;
}

inline std::string narrow(const std::wstring& wide) {
   if (wide.empty()) {
      return {};
   }
   const int need = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
   if (need <= 1) {
      return {};
   }
   std::string out(static_cast<size_t>(need - 1), '\0');
   WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, out.data(), need, nullptr, nullptr);
   return out;
}

}  // namespace phxal
