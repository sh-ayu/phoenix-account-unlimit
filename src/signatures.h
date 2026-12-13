// Build-independent AOB signature resolver for Discord Phoenix (x86-64).
//
// Locates the account-limit gates and the 5-account eviction helper directly
// inside executable PE sections so Phoenix updates do not require manual RVA
// edits. Every signature must match strictly once; zero or multiple matches
// are treated as an error so an updated build is never patched blindly.

#pragma once

#include "patch_config.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace phxal {

struct BytePattern {
   std::vector<std::uint8_t> bytes;
   std::vector<std::uint8_t> mask;  // bitmask: 0xFF = exact, 0x00 = wildcard, e.g. 0xF8 = upper 5 bits
   size_t anchorIndex = 0;
};

struct SubPatchSpec {
   const char* name;
   size_t offset;
   std::vector<std::uint8_t> expect;
   std::vector<std::uint8_t> apply;
};

struct SigGroupSpec {
   const char* groupName;
   std::vector<const char*> patternVariants;
   std::vector<SubPatchSpec> patches;
};

struct ResolvedGroup {
   std::string groupName;
   size_t matchesOriginal = 0;
   size_t matchesPatched = 0;
   std::uint64_t matchRva = 0;
   std::vector<PatchDef> patches;
};

inline bool parsePattern(const char* text, BytePattern& out) {
   out.bytes.clear();
   out.mask.clear();
   std::string token;
   const size_t len = std::strlen(text);
   for (size_t i = 0; i <= len; ++i) {
      const char c = i < len ? text[i] : ' ';
      const bool sep = c == ' ' || c == '\t' || c == ',' || c == '-';
      if (!sep) {
         token.push_back(c);
         continue;
      }
      if (token.empty()) {
         continue;
      }
      if (token == "?" || token == "??") {
         out.bytes.push_back(0);
         out.mask.push_back(0x00);
      } else {
         const size_t slash = token.find('/');
         if (slash != std::string::npos) {
            unsigned val = 0;
            unsigned msk = 0;
            const std::string left = token.substr(0, slash);
            const std::string right = token.substr(slash + 1);
            if (sscanf_s(left.c_str(), "%x", &val) != 1 || val > 0xFF ||
                sscanf_s(right.c_str(), "%x", &msk) != 1 || msk > 0xFF) {
               return false;
            }
            out.bytes.push_back(static_cast<std::uint8_t>(val & msk));
            out.mask.push_back(static_cast<std::uint8_t>(msk));
         } else {
            unsigned value = 0;
            if (sscanf_s(token.c_str(), "%x", &value) != 1 || value > 0xFF) {
               return false;
            }
            out.bytes.push_back(static_cast<std::uint8_t>(value));
            out.mask.push_back(0xFF);
         }
      }
      token.clear();
   }
   if (out.bytes.empty()) {
      return false;
   }

   // Pick a less frequent exact (0xFF-masked) byte as the memchr anchor to speed up scans.
   auto isCommon = [](std::uint8_t b) {
      return b == 0x00 || b == 0x48 || b == 0x49 || b == 0x89 || b == 0x8B || b == 0x83 ||
             b == 0xFF || b == 0xE8 || b == 0xCC || b == 0x90 || b == 0x24 || b == 0x4C;
   };
   bool haveAnchor = false;
   for (size_t i = 0; i < out.bytes.size(); ++i) {
      if (out.mask[i] == 0xFF && !isCommon(out.bytes[i])) {
         out.anchorIndex = i;
         haveAnchor = true;
         break;
      }
   }
   if (!haveAnchor) {
      for (size_t i = 0; i < out.bytes.size(); ++i) {
         if (out.mask[i] == 0xFF) {
            out.anchorIndex = i;
            haveAnchor = true;
            break;
         }
      }
   }
   return haveAnchor;
}

inline BytePattern makePatchedPattern(const BytePattern& orig, const SigGroupSpec& spec) {
   BytePattern patched = orig;
   for (const SubPatchSpec& sub : spec.patches) {
      for (size_t i = 0; i < sub.apply.size(); ++i) {
         if (sub.offset + i < patched.bytes.size()) {
            patched.bytes[sub.offset + i] = sub.apply[i];
            patched.mask[sub.offset + i] = 0xFF;
         }
      }
   }
   return patched;
}

inline bool matchAt(const std::uint8_t* ptr, const BytePattern& pat) {
   const size_t n = pat.bytes.size();
   for (size_t i = 0; i < n; ++i) {
      const std::uint8_t m = pat.mask[i];
      if (m != 0 && (ptr[i] & m) != pat.bytes[i]) {
         return false;
      }
   }
   return true;
}

inline void scanBuffer(
   const std::uint8_t* data,
   size_t size,
   std::uint64_t baseRva,
   const BytePattern& pat,
   size_t& matchCount,
   std::uint64_t& lastMatchRva) {
   const size_t patLen = pat.bytes.size();
   if (size < patLen) {
      return;
   }
   const size_t anchor = pat.anchorIndex;
   const std::uint8_t anchorByte = pat.bytes[anchor];
   const size_t limit = size - patLen;
   size_t pos = 0;
   while (pos <= limit) {
      const auto* hit = static_cast<const std::uint8_t*>(
         std::memchr(data + pos + anchor, anchorByte, (limit - pos) + 1));
      if (hit == nullptr) {
         break;
      }
      const size_t candidate = static_cast<size_t>(hit - data) - anchor;
      if (matchAt(data + candidate, pat)) {
         ++matchCount;
         lastMatchRva = baseRva + candidate;
      }
      pos = candidate + 1;
   }
}

inline const std::vector<SigGroupSpec>& builtinSignatures() {
   static const std::vector<SigGroupSpec> kSpecs = {
      {
         "add_gate",
         {
            "48 89 D6 48 83 FA 05 72 2D C6 41 18 01 48 89 4D F8 48 83 39 FD 77 14 "
            "48 8B 4D F8 E8 ?? ?? ?? ?? 90 48 8B 4D F8 E8 ?? ?? ?? ?? 90 "
            "48 8B 45 F8 48 C7 00 FF FF FF FF 48 83 FE 05 0F 92 C0",
         },
         {
            {"add_gate_count", 3, {0x48, 0x83, 0xFA, 0x05}, {0x48, 0x83, 0xFA, 0x7F}},
            {"add_gate_result", 54, {0x48, 0x83, 0xFE, 0x05}, {0x48, 0x83, 0xFE, 0x7F}},
         },
      },
      {
         "add_gate_row",
         {
            // Older Phoenix layout (e.g. 2.0.100825):
            //   call ...; nop; cmp qword [reg+disp8], 4; ja +4; mov byte [reg+disp8], 0
            "E8 ?? ?? ?? ?? 90 48 83 78/F8 ?? 04 77 04 C6 40/F8 ?? 00",
            // Newer Phoenix layout (e.g. 2.0.101304 / 2.0.101321 / 2.0.101406):
            //   call ...; nop; cmp qword [reg+disp8], 4; ja +7; mov byte [reg+disp32], 0
            "E8 ?? ?? ?? ?? 90 48 83 78/F8 ?? 04 77 07 C6 80/F8 ?? ?? 00 00 00",
         },
         {
            {"add_gate_row", 10, {0x04}, {0x7F}},
         },
      },
      {
         "keep_extra_accounts",
         {
            "48 89 CE 48 8B 5A 10 48 83 FB 05 76 61 48 89 D7 48 83 C3 FB "
            "48 C7 44 24 20 68 00 00 00 48 8D 4C 24 28 41 B9 08 00 00 00 "
            "48 89 DA 45 31 C0 E8 ?? ?? ?? ?? 48 8B 4C 24 30 83 7C 24 28 01 "
            "74 51 48 8B 44 24 38 48 89 0E 48 89 46 08 48 C7 47 10 05 00 00 00 "
            "48 89 5E 10 BA 08 02 00 00",
         },
         {
            {
               "keep_extra_accounts",
               7,
               {0x48, 0x83, 0xFB, 0x05, 0x76, 0x61},
               {0x48, 0x83, 0xFB, 0x7F, 0xEB, 0x61},
            },
         },
      },
   };
   return kSpecs;
}

struct ExecSlice {
   const std::uint8_t* data;
   size_t size;
   std::uint64_t rva;
};

inline std::vector<ResolvedGroup> resolveSignatures(const std::vector<ExecSlice>& slices) {
   std::vector<ResolvedGroup> results;
   const auto& specs = builtinSignatures();
   results.reserve(specs.size());

   for (const SigGroupSpec& spec : specs) {
      ResolvedGroup resolved;
      resolved.groupName = spec.groupName;

      std::uint64_t origRva = 0;
      std::uint64_t patchedRva = 0;
      bool parseOk = !spec.patternVariants.empty();
      for (const char* variantText : spec.patternVariants) {
         BytePattern origPat;
         if (!parsePattern(variantText, origPat)) {
            parseOk = false;
            break;
         }
         const BytePattern patchedPat = makePatchedPattern(origPat, spec);
         for (const ExecSlice& slice : slices) {
            scanBuffer(slice.data, slice.size, slice.rva, origPat, resolved.matchesOriginal, origRva);
            scanBuffer(
               slice.data, slice.size, slice.rva, patchedPat, resolved.matchesPatched, patchedRva);
         }
      }
      if (!parseOk) {
         resolved.matchesOriginal = 0;
         resolved.matchesPatched = 0;
         results.push_back(std::move(resolved));
         continue;
      }

      if (resolved.matchesOriginal == 1 && resolved.matchesPatched == 0) {
         resolved.matchRva = origRva;
      } else if (resolved.matchesOriginal == 0 && resolved.matchesPatched == 1) {
         resolved.matchRva = patchedRva;
      }

      if (resolved.matchRva != 0) {
         for (const SubPatchSpec& sub : spec.patches) {
            PatchDef def;
            def.name = sub.name;
            def.rva = resolved.matchRva + sub.offset;
            def.expect = sub.expect;
            def.apply = sub.apply;
            def.enabled = true;
            resolved.patches.push_back(std::move(def));
         }
      }
      results.push_back(std::move(resolved));
   }
   return results;
}

inline std::vector<ResolvedGroup> resolveSignaturesInMemory(const std::uint8_t* base) {
   const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
   if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
      return {};
   }
   const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
   if (nt->Signature != IMAGE_NT_SIGNATURE ||
       nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
      return {};
   }
   std::vector<ExecSlice> slices;
   const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
   for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
      if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
          (sec->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
         continue;
      }
      const size_t span = sec->Misc.VirtualSize != 0 ? sec->Misc.VirtualSize : sec->SizeOfRawData;
      if (span == 0) {
         continue;
      }
      slices.push_back({base + sec->VirtualAddress, span, sec->VirtualAddress});
   }
   return resolveSignatures(slices);
}

inline std::vector<ResolvedGroup> resolveSignaturesOnDisk(const std::vector<char>& image) {
   if (image.size() < sizeof(IMAGE_DOS_HEADER)) {
      return {};
   }
   const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.data());
   if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
       static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image.size()) {
      return {};
   }
   const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
   if (nt->Signature != IMAGE_NT_SIGNATURE ||
       nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
      return {};
   }
   std::vector<ExecSlice> slices;
   const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
   for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
      if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
          (sec->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
         continue;
      }
      if (sec->PointerToRawData >= image.size() || sec->SizeOfRawData == 0) {
         continue;
      }
      const size_t avail = image.size() - sec->PointerToRawData;
      const size_t span = sec->SizeOfRawData < avail ? sec->SizeOfRawData : avail;
      slices.push_back(
         {reinterpret_cast<const std::uint8_t*>(image.data() + sec->PointerToRawData),
          span,
          sec->VirtualAddress});
   }
   return resolveSignatures(slices);
}

}  // namespace phxal
