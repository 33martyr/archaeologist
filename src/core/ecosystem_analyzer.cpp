#include "archaeologist/ecosystem_analyzer.hpp"
#include "archaeologist/pipeline.hpp"

#include <Zydis/Zydis.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <unordered_map>

namespace archaeologist {

std::string format_cross_module_link_kind(CrossModuleLinkKind kind) {
    switch (kind) {
        case CrossModuleLinkKind::ImportExportSymbol:     return "PE Import -> Export";
        case CrossModuleLinkKind::DelayImportSymbol:      return "PE Delay-Import -> Export";
        case CrossModuleLinkKind::DynamicImportSymbol:    return "Dynamic GetProcAddress -> Export";
        case CrossModuleLinkKind::UserToKernelDeviceLink: return "User -> Kernel Device Symlink";
        case CrossModuleLinkKind::UserToKernelIoctl:      return "User IOCTL Call -> Driver Handler";
    }
    return "Cross-Module Link";
}

std::string format_link_certainty(LinkCertainty certainty) {
    switch (certainty) {
        case LinkCertainty::Confirmed: return "Confirmed";
        case LinkCertainty::Possible:  return "Possible";
    }
    return "Possible";
}

namespace {

std::string lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Canonicalize x86/x64 general-purpose register to its 64-bit architectural group index (0..15), or -1
int canonical_gpr(ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_RAX: return 0;
        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_RCX: return 1;
        case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_RDX: return 2;
        case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_RBX: return 3;
        case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_RSP: return 4;
        case ZYDIS_REGISTER_BPL: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_RBP: return 5;
        case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_RSI: return 6;
        case ZYDIS_REGISTER_DIL: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_RDI: return 7;
        case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R8: return 8;
        case ZYDIS_REGISTER_R9B: case ZYDIS_REGISTER_R9W: case ZYDIS_REGISTER_R9D: case ZYDIS_REGISTER_R9: return 9;
        case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10: return 10;
        case ZYDIS_REGISTER_R11B: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11: return 11;
        case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12: return 12;
        case ZYDIS_REGISTER_R13B: case ZYDIS_REGISTER_R13W: case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13: return 13;
        case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14: return 14;
        case ZYDIS_REGISTER_R15B: case ZYDIS_REGISTER_R15W: case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15: return 15;
        default: return -1;
    }
}

std::string extract_device_leaf(const std::string& raw_path) {
    const std::string prefixes[] = {"\\\\.\\", "\\??\\", "\\DosDevices\\", "\\Device\\", "\\GLOBAL??\\"};
    for (const auto& pre : prefixes) {
        if (raw_path.size() > pre.size()) {
            bool match = true;
            for (size_t i = 0; i < pre.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(raw_path[i])) !=
                    std::tolower(static_cast<unsigned char>(pre[i]))) {
                    match = false;
                    break;
                }
            }
            if (match) {
                std::string leaf = raw_path.substr(pre.size());
                const auto slash = leaf.find('\\');
                if (slash != std::string::npos) leaf.resize(slash);
                return lower_ascii(leaf);
            }
        }
    }
    return {};
}

struct LoadedModuleBundle {
    std::filesystem::path path;
    std::string file_name;
    std::string lower_name;
    AnalysisPipeline pipeline;
    AnalysisSession session;
};

struct UserIoctlCallSite {
    uint32_t ioctl_code = 0;
    uint32_t func_rva = 0;
    uint32_t call_rva = 0;
    std::string api_name;
    std::string recovery_trail;
    double confidence = 0.90;
};

struct UserDeviceStringSite {
    std::string raw_string;
    std::string leaf_lower;
    uint32_t string_rva = 0;
    uint32_t func_rva = 0;
};

struct DynamicApiResolveSite {
    std::string proc_name;
    uint32_t func_rva = 0;
    uint32_t call_rva = 0;
    uint32_t string_rva = 0;
};

// API-aware register & stack-slot dataflow tracker for:
// - `DeviceIoControl` (x64 EDX/RDX; x86 2nd stack push)
// - `NtDeviceIoControlFile` / `ZwDeviceIoControlFile` (x64 6th arg [rsp+0x28]; x86 6th stack push)
// - `GetProcAddress` (x64 RDX -> ASCII string RVA; x86 2nd stack push -> ASCII string VA)
// - Win32 `\\.\<Device>` path references (ASCII & UTF-16LE)
void harvest_user_mode_driver_interactions(
    const PEImage& pe,
    const AnalysisSession& session,
    std::vector<UserDeviceStringSite>& out_dev_strings,
    std::vector<UserIoctlCallSite>& out_ioctl_calls,
    std::vector<DynamicApiResolveSite>& out_dynamic_resolves,
    std::unordered_map<uint32_t, uint32_t>& out_first_import_callsite_by_iat) {
    const auto& raw = pe.raw_bytes();

    // 1. Scan sections for `\\.\...` or `\??\...` user-mode Win32 device paths (ASCII + UTF-16LE)
    std::unordered_map<uint32_t, size_t> dev_site_by_rva;
    auto record_str = [&](const std::string& s, uint32_t rva) {
        if (dev_site_by_rva.contains(rva)) return;
        const std::string leaf = extract_device_leaf(s);
        if (leaf.size() >= 3) {
            dev_site_by_rva[rva] = out_dev_strings.size();
            out_dev_strings.push_back(UserDeviceStringSite{s, leaf, rva, 0});
        }
    };

    for (const auto& sec : pe.sections()) {
        if (sec.raw_size < 6 || sec.raw_offset + sec.raw_size > raw.size()) continue;
        const uint8_t* base = raw.data() + sec.raw_offset;

        for (uint32_t i = 0; i + 6 < sec.raw_size; ++i) {
            if (base[i] != '\\') continue;
            std::string buf;
            uint32_t j = i;
            while (j < sec.raw_size && buf.size() < 128 && base[j] >= 0x20 && base[j] <= 0x7E) {
                buf.push_back(static_cast<char>(base[j++]));
            }
            if (j < sec.raw_size && base[j] == 0 && buf.size() >= 6) {
                record_str(buf, sec.virtual_address + i);
                i = j;
            }
        }
        for (uint32_t i = 0; i + 12 < sec.raw_size; i += 2) {
            if (base[i] != '\\' || base[i + 1] != 0) continue;
            std::string buf;
            uint32_t j = i;
            while (j + 1 < sec.raw_size && buf.size() < 128 &&
                   base[j] >= 0x20 && base[j] <= 0x7E && base[j + 1] == 0) {
                buf.push_back(static_cast<char>(base[j]));
                j += 2;
            }
            if (j + 1 < sec.raw_size && base[j] == 0 && base[j + 1] == 0 && buf.size() >= 6) {
                record_str(buf, sec.virtual_address + i);
                i = j;
            }
        }
    }

    // 2. Zydis API-aware dataflow scan across discovered functions
    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    for (const auto& fn : session.model.functions) {
        uint32_t cur = fn.rva;
        const uint32_t limit = std::min(fn.end_rva > fn.rva ? fn.end_rva : (fn.rva + 0x800u), fn.rva + 0x2000u);

        // Rolling intra-procedural register & stack-slot constant/string-RVA state
        std::unordered_map<int, uint32_t> reg_imm;
        std::unordered_map<int, uint32_t> reg_str_rva;
        std::unordered_map<int64_t, uint32_t> rsp_slot_imm; // [rsp + disp] -> imm32
        std::vector<std::optional<uint32_t>> x86_push_imm;  // Most-recent PUSH at back()
        std::vector<std::optional<uint32_t>> x86_push_str;  // Most-recent PUSH string RVA at back()

        for (int step = 0; step < 600 && cur < limit; ++step) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, limit - cur), &insn, ops))) break;

            // Track RIP-relative string xrefs (Win32 device paths & GetProcAddress symbol names)
            for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
                const auto& op = ops[oi];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, pe.image_base() + cur, &va))) {
                        if (auto ref_rva = pe.va_to_rva(va)) {
                            auto dit = dev_site_by_rva.find(*ref_rva);
                            if (dit != dev_site_by_rva.end() && out_dev_strings[dit->second].func_rva == 0) {
                                out_dev_strings[dit->second].func_rva = fn.rva;
                            }
                        }
                    }
                }
            }

            // Update register / stack-slot dataflow state
            if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                const int dst_r = canonical_gpr(ops[0].reg.value);
                if (dst_r >= 0) {
                    reg_imm.erase(dst_r);
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &va))) {
                        if (auto rva = pe.va_to_rva(va)) {
                            reg_str_rva[dst_r] = *rva;
                        }
                    }
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2) {
                if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const int dst_r = canonical_gpr(ops[0].reg.value);
                    if (dst_r >= 0) {
                        if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                            reg_imm[dst_r] = static_cast<uint32_t>(ops[1].imm.value.u);
                            if (!pe.is_64bit()) {
                                if (auto srva = pe.va_to_rva(ops[1].imm.value.u)) {
                                    reg_str_rva[dst_r] = *srva;
                                } else {
                                    reg_str_rva.erase(dst_r);
                                }
                            } else {
                                reg_str_rva.erase(dst_r);
                            }
                        } else if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const int src_r = canonical_gpr(ops[1].reg.value);
                            if (src_r >= 0 && reg_imm.contains(src_r)) {
                                reg_imm[dst_r] = reg_imm[src_r];
                            } else {
                                reg_imm.erase(dst_r);
                            }
                            if (src_r >= 0 && reg_str_rva.contains(src_r)) {
                                reg_str_rva[dst_r] = reg_str_rva[src_r];
                            } else {
                                reg_str_rva.erase(dst_r);
                            }
                        } else {
                            reg_imm.erase(dst_r);
                            reg_str_rva.erase(dst_r);
                        }
                    }
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                           (ops[0].mem.base == ZYDIS_REGISTER_RSP || ops[0].mem.base == ZYDIS_REGISTER_ESP)) {
                    const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                    if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        rsp_slot_imm[disp] = static_cast<uint32_t>(ops[1].imm.value.u);
                    } else if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        const int src_r = canonical_gpr(ops[1].reg.value);
                        if (src_r >= 0 && reg_imm.contains(src_r)) {
                            rsp_slot_imm[disp] = reg_imm[src_r];
                        } else {
                            rsp_slot_imm.erase(disp);
                        }
                    } else {
                        rsp_slot_imm.erase(disp);
                    }
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_XOR && insn.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[0].reg.value == ops[1].reg.value) {
                const int dst_r = canonical_gpr(ops[0].reg.value);
                if (dst_r >= 0) {
                    reg_imm[dst_r] = 0u;
                    reg_str_rva.erase(dst_r);
                }
            } else if (!pe.is_64bit() && insn.mnemonic == ZYDIS_MNEMONIC_PUSH && insn.operand_count_visible == 1) {
                if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const uint32_t imm = static_cast<uint32_t>(ops[0].imm.value.u);
                    x86_push_imm.push_back(imm);
                    x86_push_str.push_back(pe.va_to_rva(imm));
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const int src_r = canonical_gpr(ops[0].reg.value);
                    x86_push_imm.push_back((src_r >= 0 && reg_imm.contains(src_r))
                                               ? std::optional<uint32_t>(reg_imm[src_r])
                                               : std::nullopt);
                    x86_push_str.push_back((src_r >= 0 && reg_str_rva.contains(src_r))
                                               ? std::optional<uint32_t>(reg_str_rva[src_r])
                                               : std::nullopt);
                } else {
                    x86_push_imm.push_back(std::nullopt);
                    x86_push_str.push_back(std::nullopt);
                }
                if (x86_push_imm.size() > 16) {
                    x86_push_imm.erase(x86_push_imm.begin());
                    x86_push_str.erase(x86_push_str.begin());
                }
            }

            // Evaluate CALL / tail-JMP to imported APIs
            if ((insn.mnemonic == ZYDIS_MNEMONIC_CALL || insn.mnemonic == ZYDIS_MNEMONIC_JMP) &&
                insn.operand_count_visible >= 1) {
                uint32_t target_rva = 0;
                if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                        target_rva = pe.va_to_rva(va).value_or(0);
                    }
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                        target_rva = pe.va_to_rva(va).value_or(0);
                    }
                } else if (!pe.is_64bit() && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                           ops[0].mem.base == ZYDIS_REGISTER_NONE && ops[0].mem.disp.has_displacement) {
                    target_rva = pe.va_to_rva(static_cast<uint64_t>(ops[0].mem.disp.value)).value_or(0);
                }

                if (target_rva != 0) {
                    if (const auto* imp = pe.resolve_import_target(target_rva)) {
                        if (!out_first_import_callsite_by_iat.contains(imp->iat_rva)) {
                            out_first_import_callsite_by_iat[imp->iat_rva] = cur;
                        }

                        // API-aware IOCTL argument recovery:
                        if (imp->function_name == "DeviceIoControl") {
                            if (pe.is_64bit()) {
                                if (auto it = reg_imm.find(2 /* RDX/EDX */); it != reg_imm.end() && it->second > 0xFFFFu) {
                                    out_ioctl_calls.push_back(UserIoctlCallSite{
                                        it->second, fn.rva, cur, "DeviceIoControl",
                                        "x64 arg2 via EDX/RDX dataflow", 0.94});
                                }
                            } else {
                                // x86 stdcall: args pushed right-to-left -> arg2 is 2nd from top (back() - 1)
                                if (x86_push_imm.size() >= 2 && x86_push_imm[x86_push_imm.size() - 2].has_value()) {
                                    const uint32_t code = *x86_push_imm[x86_push_imm.size() - 2];
                                    if (code > 0xFFFFu) {
                                        out_ioctl_calls.push_back(UserIoctlCallSite{
                                            code, fn.rva, cur, "DeviceIoControl",
                                            "x86 arg2 via stdcall stack push", 0.92});
                                    }
                                }
                            }
                        } else if (imp->function_name == "NtDeviceIoControlFile" ||
                                   imp->function_name == "ZwDeviceIoControlFile") {
                            // NTSTATUS NtDeviceIoControlFile(
                            //   1: FileHandle (RCX), 2: Event (RDX), 3: ApcRoutine (R8), 4: ApcContext (R9),
                            //   5: IoStatusBlock ([rsp+0x20]), 6: IoControlCode ([rsp+0x28]), ...
                            // )
                            if (pe.is_64bit()) {
                                if (auto it = rsp_slot_imm.find(0x28); it != rsp_slot_imm.end() && it->second > 0xFFFFu) {
                                    out_ioctl_calls.push_back(UserIoctlCallSite{
                                        it->second, fn.rva, cur, imp->function_name,
                                        "x64 arg6 via [rsp+0x28] stack-slot dataflow", 0.93});
                                }
                            } else {
                                // x86 stdcall: arg6 is 6th from top (back() - 5)
                                if (x86_push_imm.size() >= 6 && x86_push_imm[x86_push_imm.size() - 6].has_value()) {
                                    const uint32_t code = *x86_push_imm[x86_push_imm.size() - 6];
                                    if (code > 0xFFFFu) {
                                        out_ioctl_calls.push_back(UserIoctlCallSite{
                                            code, fn.rva, cur, imp->function_name,
                                            "x86 arg6 via stdcall stack push", 0.91});
                                    }
                                }
                            }
                        } else if (imp->function_name == "GetProcAddress") {
                            std::optional<uint32_t> sym_str_rva;
                            if (pe.is_64bit()) {
                                if (auto it = reg_str_rva.find(2 /* RDX */); it != reg_str_rva.end()) {
                                    sym_str_rva = it->second;
                                }
                            } else if (x86_push_str.size() >= 2) {
                                sym_str_rva = x86_push_str[x86_push_str.size() - 2];
                            }
                            if (sym_str_rva) {
                                if (auto sym_name = pe.read_cstring(*sym_str_rva, 128);
                                    sym_name && sym_name->size() >= 3) {
                                    out_dynamic_resolves.push_back(DynamicApiResolveSite{
                                        *sym_name, fn.rva, cur, *sym_str_rva});
                                }
                            }
                        }
                    }
                }

                if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                    // Clobber volatile registers & x86 stdcall stack history across calls
                    for (int vr : {0, 1, 2, 8, 9, 10, 11}) {
                        reg_imm.erase(vr);
                        reg_str_rva.erase(vr);
                    }
                    rsp_slot_imm.clear();
                    x86_push_imm.clear();
                    x86_push_str.clear();
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
    }
}

} // namespace

std::vector<std::filesystem::path> EcosystemAnalyzer::discover_modules_in_directory(
    const std::filesystem::path& dir_path) {
    std::vector<std::filesystem::path> out;
    std::error_code ec;
    if (!std::filesystem::exists(dir_path, ec)) return out;
    for (const auto& entry : std::filesystem::directory_iterator(dir_path, ec)) {
        if (!entry.is_regular_file()) continue;
        const std::string ext = lower_ascii(entry.path().extension().string());
        if (ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".asi") {
            out.push_back(entry.path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool EcosystemAnalyzer::analyze_modules(
    const std::vector<std::filesystem::path>& module_paths,
    EcosystemReport& out_report,
    std::string* err) {
    out_report = EcosystemReport{};
    if (module_paths.empty()) {
        if (err) *err = "No PE modules specified for Ecosystem Analysis.";
        return false;
    }

    std::vector<std::unique_ptr<LoadedModuleBundle>> bundles;
    std::unordered_map<std::string, size_t> bundle_by_lower_name;

    for (const auto& mp : module_paths) {
        auto b = std::make_unique<LoadedModuleBundle>();
        b->path = mp;
        b->file_name = mp.filename().string();
        b->lower_name = lower_ascii(b->file_name);

        PipelineOptions popts;
        popts.binary_path = mp;
        popts.auto_load_adjacent_pdb = false;
        if (!b->pipeline.run(popts, b->session, err)) {
            return false;
        }

        uint32_t app_cls = 0;
        for (const auto& c : b->session.model.classes) {
            if (c.domain == ClassDomain::Application) ++app_cls;
        }

        EcosystemModuleSummary ms;
        ms.file_name = b->file_name;
        ms.file_path = mp.string();
        ms.role = b->session.model.security.driver.role;
        ms.is_64bit = b->session.model.binary.is_64bit;
        ms.app_classes = app_cls;
        ms.functions = static_cast<uint32_t>(b->session.model.functions.size());
        ms.exports = b->session.model.binary.export_count;
        ms.imports = b->session.model.binary.import_count;
        ms.ioctls = static_cast<uint32_t>(b->session.model.security.driver.ioctls.size());
        out_report.modules.push_back(std::move(ms));

        bundle_by_lower_name[b->lower_name] = bundles.size();
        bundles.push_back(std::move(b));
    }

    // Index kernel driver device symlinks, decoded IOCTL handlers & exported symbol names across all modules
    std::unordered_map<std::string, std::pair<size_t, uint32_t>> driver_by_device_leaf;
    std::unordered_map<uint32_t, std::pair<size_t, DecodedIoctl>> driver_by_ioctl_code;
    std::unordered_map<std::string, std::pair<size_t, uint32_t>> export_by_name;

    for (size_t bi = 0; bi < bundles.size(); ++bi) {
        const auto& drv = bundles[bi]->session.model.security.driver;
        for (const auto& di : drv.device_interfaces) {
            const std::string leaf = extract_device_leaf(di.path);
            if (!leaf.empty()) {
                driver_by_device_leaf[leaf] = {bi, di.xref_func_rva != 0 ? di.xref_func_rva : di.string_rva};
            }
        }
        for (const auto& io : drv.ioctls) {
            driver_by_ioctl_code[io.ioctl_code] = {bi, io};
        }
        for (const auto& exp : bundles[bi]->pipeline.pe_image().exports()) {
            if (!exp.name.empty()) {
                export_by_name[exp.name] = {bi, exp.rva};
            }
        }
    }

    std::set<std::string> external_deps;

    // Resolve Cross-Module Links for every module
    for (size_t bi = 0; bi < bundles.size(); ++bi) {
        const auto& src = *bundles[bi];
        const auto& pe = src.pipeline.pe_image();

        std::vector<UserDeviceStringSite> dev_strings;
        std::vector<UserIoctlCallSite> ioctl_calls;
        std::vector<DynamicApiResolveSite> dynamic_resolves;
        std::unordered_map<uint32_t, uint32_t> callsite_by_iat;
        harvest_user_mode_driver_interactions(
            pe, src.session, dev_strings, ioctl_calls, dynamic_resolves, callsite_by_iat);

        // 1. PE Import & Delay-Import -> Export Bindings (Confirmed)
        for (const auto& [iat_rva, imp] : pe.imports_by_iat_rva()) {
            const std::string target_mod_lower = lower_ascii(imp.module_name);
            auto tit = bundle_by_lower_name.find(target_mod_lower);
            if (tit == bundle_by_lower_name.end()) {
                external_deps.insert(imp.module_name);
                continue;
            }

            const auto& dst = *bundles[tit->second];
            uint32_t dst_exp_rva = 0;
            for (const auto& exp : dst.pipeline.pe_image().exports()) {
                if ((!imp.by_ordinal && exp.name == imp.function_name) ||
                    (imp.by_ordinal && exp.ordinal == imp.ordinal)) {
                    dst_exp_rva = exp.rva;
                    break;
                }
            }

            std::string attributed_subsys;
            if (dst_exp_rva != 0) {
                if (const auto* fn = dst.session.model.find_function(dst_exp_rva)) {
                    if (!fn->attributed_class_key.empty()) {
                        if (const auto* cls = dst.session.model.find_class(fn->attributed_class_key)) {
                            attributed_subsys = dst.session.effective_qualified_name(*cls);
                        }
                    }
                }
            }

            const uint32_t src_site = callsite_by_iat.contains(iat_rva) ? callsite_by_iat[iat_rva] : iat_rva;
            CrossModuleLink link;
            link.kind = imp.is_delayed ? CrossModuleLinkKind::DelayImportSymbol
                                       : CrossModuleLinkKind::ImportExportSymbol;
            link.certainty = (dst_exp_rva != 0) ? LinkCertainty::Confirmed : LinkCertainty::Possible;
            link.confidence = (dst_exp_rva != 0) ? 0.99 : 0.70;
            link.from_module = src.file_name;
            link.to_module = dst.file_name;
            link.artifact_name = imp.function_name;
            link.from_rva = src_site;
            link.to_rva = dst_exp_rva;
            link.target_subsystem = attributed_subsys;
            link.evidence = src.file_name + " (" + format_rva_hex(src_site) + ") " +
                            (imp.is_delayed ? "delay-imports " : "imports ") +
                            dst.file_name + "!" + imp.function_name +
                            (dst_exp_rva ? (" @ export RVA " + format_rva_hex(dst_exp_rva)) : "") +
                            (!attributed_subsys.empty() ? (" [subsystem: " + attributed_subsys + "]") : "");
            out_report.links.push_back(std::move(link));
        }

        // 2. Dynamic `GetProcAddress` -> Sibling Export Bindings (Possible)
        for (const auto& dr : dynamic_resolves) {
            auto eit = export_by_name.find(dr.proc_name);
            if (eit != export_by_name.end() && eit->second.first != bi) {
                const auto& dst = *bundles[eit->second.first];
                CrossModuleLink link;
                link.kind = CrossModuleLinkKind::DynamicImportSymbol;
                link.certainty = LinkCertainty::Possible;
                link.confidence = 0.78;
                link.from_module = src.file_name;
                link.to_module = dst.file_name;
                link.artifact_name = dr.proc_name;
                link.from_rva = dr.call_rva;
                link.to_rva = eit->second.second;
                link.target_subsystem = "Dynamically Resolved Export";
                link.evidence = src.file_name + " calls GetProcAddress(\"" + dr.proc_name + "\") @ " +
                                format_rva_hex(dr.call_rva) + " matching export in " + dst.file_name +
                                " @ " + format_rva_hex(eit->second.second) +
                                " (module handle not statically proven)";
                out_report.links.push_back(std::move(link));
            }
        }

        // 3. User -> Kernel Device Symbolic Link Matches (Possible until correlated with CreateFile handle)
        if (!src.session.model.security.driver.is_kernel_driver()) {
            for (const auto& ds : dev_strings) {
                auto dit = driver_by_device_leaf.find(ds.leaf_lower);
                if (dit != driver_by_device_leaf.end() && dit->second.first != bi) {
                    const auto& dst = *bundles[dit->second.first];
                    CrossModuleLink link;
                    link.kind = CrossModuleLinkKind::UserToKernelDeviceLink;
                    link.certainty = (ds.func_rva != 0) ? LinkCertainty::Confirmed : LinkCertainty::Possible;
                    link.confidence = (ds.func_rva != 0) ? 0.88 : 0.65;
                    link.from_module = src.file_name;
                    link.to_module = dst.file_name;
                    link.artifact_name = ds.raw_string;
                    link.from_rva = ds.func_rva != 0 ? ds.func_rva : ds.string_rva;
                    link.to_rva = dit->second.second;
                    link.target_subsystem = "DriverEntry / Symbolic Link";
                    link.evidence = src.file_name + " references Win32 device path \"" + ds.raw_string +
                                    "\" (@ " + format_rva_hex(ds.string_rva) +
                                    (ds.func_rva ? (", xref from fn " + format_rva_hex(ds.func_rva)) : ", unreferenced string") +
                                    ") exposed by kernel driver " + dst.file_name;
                    out_report.links.push_back(std::move(link));
                }
            }

            // 4. API-Aware User `DeviceIoControl` / `NtDeviceIoControlFile` -> Kernel `IRP_MJ_DEVICE_CONTROL` `CTL_CODE`
            for (const auto& ic : ioctl_calls) {
                auto iit = driver_by_ioctl_code.find(ic.ioctl_code);
                if (iit != driver_by_ioctl_code.end() && iit->second.first != bi) {
                    const auto& dst = *bundles[iit->second.first];
                    const auto& kio = iit->second.second;
                    CrossModuleLink link;
                    link.kind = CrossModuleLinkKind::UserToKernelIoctl;
                    link.certainty = LinkCertainty::Confirmed;
                    link.confidence = ic.confidence;
                    link.from_module = src.file_name;
                    link.to_module = dst.file_name;
                    link.artifact_name = "IOCTL " + format_rva_hex(ic.ioctl_code) + " (" + kio.transfer_method + ")";
                    link.from_rva = ic.call_rva;
                    link.to_rva = kio.handler_func_rva;
                    link.target_subsystem = "IRP_MJ_DEVICE_CONTROL";
                    link.evidence = src.file_name + " dispatches " + ic.api_name + "(" + format_rva_hex(ic.ioctl_code) +
                                    ") @ RVA " + format_rva_hex(ic.call_rva) + " [" + ic.recovery_trail +
                                    "] -> handled by " + dst.file_name + " IRP_MJ_DEVICE_CONTROL @ RVA " +
                                    format_rva_hex(kio.handler_func_rva) + " (cmp @ " + format_rva_hex(kio.cmp_insn_rva) + ")";
                    out_report.links.push_back(std::move(link));
                }
            }
        }
    }

    out_report.external_system_dependencies.assign(external_deps.begin(), external_deps.end());
    return true;
}

std::string EcosystemAnalyzer::format_markdown_report(const EcosystemReport& rep) {
    std::ostringstream oss;
    oss << "# ABI Archaeologist — Multi-Module Ecosystem Graph Report\n\n";

    oss << "## 1. Analyzed Ecosystem Modules (" << rep.modules.size() << ")\n\n";
    oss << "| Module | Classified Role | Arch | App Classes | Functions | Exports | Decoded IOCTLs |\n";
    oss << "| :--- | :--- | :---: | ---: | ---: | ---: | ---: |\n";
    for (const auto& m : rep.modules) {
        oss << "| **`" << m.file_name << "`** | " << format_binary_role(m.role)
            << " | " << (m.is_64bit ? "x64" : "x86")
            << " | " << m.app_classes
            << " | " << m.functions
            << " | " << m.exports
            << " | " << m.ioctls << " |\n";
    }
    oss << "\n";

    oss << "## 2. Cross-Module Interaction Graph\n\n";
    oss << "```mermaid\nflowchart LR\n";
    for (size_t i = 0; i < rep.modules.size(); ++i) {
        oss << "    M" << i << "[\"" << rep.modules[i].file_name << "\\n("
            << format_binary_role(rep.modules[i].role) << ")\"]\n";
    }
    std::map<std::string, size_t> mod_idx;
    for (size_t i = 0; i < rep.modules.size(); ++i) mod_idx[rep.modules[i].file_name] = i;
    for (const auto& l : rep.links) {
        if (mod_idx.contains(l.from_module) && mod_idx.contains(l.to_module)) {
            const char* arrow = (l.certainty == LinkCertainty::Confirmed) ? " --> " : " -.-> ";
            oss << "    M" << mod_idx[l.from_module] << " -- \"" << l.artifact_name
                << "\"" << arrow << "M" << mod_idx[l.to_module] << "\n";
        }
    }
    oss << "```\n\n";

    oss << "## 3. RVA-Cited Cross-Binary Bindings (" << rep.links.size() << ")\n\n";
    if (rep.links.empty()) {
        oss << "_No direct cross-module import/export or user-to-kernel IOCTL bindings detected among the supplied binaries._\n";
    } else {
        for (const auto& l : rep.links) {
            char cbuf[32];
            std::snprintf(cbuf, sizeof(cbuf), "%d%%", static_cast<int>(l.confidence * 100.0 + 0.5));
            oss << "- **[" << format_cross_module_link_kind(l.kind) << " | "
                << format_link_certainty(l.certainty) << " " << cbuf << "]** `"
                << l.from_module << "` -> `" << l.to_module << "` via **`" << l.artifact_name << "`**\n"
                << "  - Evidence: " << l.evidence << "\n";
        }
    }
    return oss.str();
}

std::string EcosystemAnalyzer::to_json_string(const EcosystemReport& rep) {
    nlohmann::json j;
    j["schema"] = "abi_archaeologist_ecosystem_v2";

    nlohmann::json mods = nlohmann::json::array();
    for (const auto& m : rep.modules) {
        mods.push_back({
            {"file_name", m.file_name},
            {"role", format_binary_role(m.role)},
            {"arch", m.is_64bit ? "x64" : "x86"},
            {"app_classes", m.app_classes},
            {"functions", m.functions},
            {"exports", m.exports},
            {"imports", m.imports},
            {"ioctls", m.ioctls}
        });
    }
    j["modules"] = std::move(mods);

    nlohmann::json lnks = nlohmann::json::array();
    for (const auto& l : rep.links) {
        lnks.push_back({
            {"kind", format_cross_module_link_kind(l.kind)},
            {"certainty", format_link_certainty(l.certainty)},
            {"confidence", l.confidence},
            {"from_module", l.from_module},
            {"to_module", l.to_module},
            {"artifact", l.artifact_name},
            {"from_rva", format_rva_hex(l.from_rva)},
            {"to_rva", format_rva_hex(l.to_rva)},
            {"target_subsystem", l.target_subsystem},
            {"evidence", l.evidence}
        });
    }
    j["cross_module_links"] = std::move(lnks);
    j["external_system_dependencies"] = rep.external_system_dependencies;
    return j.dump(2);
}

bool EcosystemAnalyzer::write_reports(
    const EcosystemReport& rep,
    const std::filesystem::path& out_dir,
    std::string* err) {
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);
    if (ec) {
        if (err) *err = "Failed creating ecosystem output directory: " + ec.message();
        return false;
    }
    {
        std::ofstream md(out_dir / "ecosystem_report.md", std::ios::binary);
        if (!md) {
            if (err) *err = "Failed writing ecosystem_report.md";
            return false;
        }
        md << format_markdown_report(rep);
    }
    {
        std::ofstream jf(out_dir / "ecosystem_graph.json", std::ios::binary);
        if (!jf) {
            if (err) *err = "Failed writing ecosystem_graph.json";
            return false;
        }
        jf << to_json_string(rep);
    }
    return true;
}

} // namespace archaeologist
