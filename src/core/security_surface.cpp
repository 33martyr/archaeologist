#include "archaeologist/security_surface.hpp"
#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <Zydis/Zydis.h>
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <wincrypt.h>
#include <softpub.h>
#include <wintrust.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

std::string format_binary_role(BinaryRole role) {
    switch (role) {
        case BinaryRole::UserModePE:         return "User-Mode PE Application / Library";
        case BinaryRole::NativeUserModeNT:   return "Native NT User-Mode Image (Non-Driver)";
        case BinaryRole::KernelDriver_WDM:   return "Windows Kernel Driver (WDM)";
        case BinaryRole::KernelDriver_WDF:   return "Windows Kernel Driver (KMDF / WDF)";
        case BinaryRole::KernelMinifilter:   return "Windows File System Minifilter Driver";
    }
    return "Unknown PE Role";
}

uint32_t SecuritySurfaceAnalyzer::compute_pe_checksum(const std::vector<uint8_t>& raw_pe) {
    if (raw_pe.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_pe.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;

    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) + 68 > raw_pe.size()) return 0;

    // In both PE32 and PE32+, OptionalHeader.CheckSum sits at opt_off + 64 (4 bytes)
    const size_t checksum_off = nt_off + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) + 64;

    uint64_t sum = 0;
    const size_t word_limit = raw_pe.size() & ~static_cast<size_t>(1);
    for (size_t i = 0; i < word_limit; i += 2) {
        if (i == checksum_off || i == checksum_off + 2) continue;
        const uint16_t w = static_cast<uint16_t>(raw_pe[i]) |
                           (static_cast<uint16_t>(raw_pe[i + 1]) << 8);
        sum += w;
        if (sum > 0xFFFFFFFFull) {
            sum = (sum & 0xFFFFFFFFull) + (sum >> 32);
        }
    }
    if (raw_pe.size() & 1) {
        sum += raw_pe.back();
    }
    sum = (sum & 0xFFFFull) + (sum >> 16);
    sum += (sum >> 16);
    sum &= 0xFFFFull;
    return static_cast<uint32_t>(sum + raw_pe.size());
}

namespace {

std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

double compute_shannon_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<uint64_t, 256> freq{};
    for (size_t i = 0; i < len; ++i) ++freq[data[i]];

    double entropy = 0.0;
    const double inv_n = 1.0 / static_cast<double>(len);
    for (uint64_t count : freq) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) * inv_n;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

ZydisRegister canon_gpr64(ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_RAX: return ZYDIS_REGISTER_RAX;
        case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_RBX: return ZYDIS_REGISTER_RBX;
        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_RCX: return ZYDIS_REGISTER_RCX;
        case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_RDX: return ZYDIS_REGISTER_RDX;
        case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_RSI: return ZYDIS_REGISTER_RSI;
        case ZYDIS_REGISTER_DIL: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_RDI: return ZYDIS_REGISTER_RDI;
        case ZYDIS_REGISTER_BPL: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_RBP: return ZYDIS_REGISTER_RBP;
        case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_RSP: return ZYDIS_REGISTER_RSP;
        case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R8: return ZYDIS_REGISTER_R8;
        case ZYDIS_REGISTER_R9B: case ZYDIS_REGISTER_R9W: case ZYDIS_REGISTER_R9D: case ZYDIS_REGISTER_R9: return ZYDIS_REGISTER_R9;
        case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10: return ZYDIS_REGISTER_R10;
        case ZYDIS_REGISTER_R11B: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11: return ZYDIS_REGISTER_R11;
        case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12: return ZYDIS_REGISTER_R12;
        case ZYDIS_REGISTER_R13B: case ZYDIS_REGISTER_R13W: case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13: return ZYDIS_REGISTER_R13;
        case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14: return ZYDIS_REGISTER_R14;
        case ZYDIS_REGISTER_R15B: case ZYDIS_REGISTER_R15W: case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15: return ZYDIS_REGISTER_R15;
        default: return r;
    }
}

std::string irp_major_name_for_index(uint32_t idx) {
    static const char* kNames[28] = {
        "IRP_MJ_CREATE",                   "IRP_MJ_CREATE_NAMED_PIPE",
        "IRP_MJ_CLOSE",                    "IRP_MJ_READ",
        "IRP_MJ_WRITE",                   "IRP_MJ_QUERY_INFORMATION",
        "IRP_MJ_SET_INFORMATION",          "IRP_MJ_QUERY_EA",
        "IRP_MJ_SET_EA",                   "IRP_MJ_FLUSH_BUFFERS",
        "IRP_MJ_QUERY_VOLUME_INFORMATION", "IRP_MJ_SET_VOLUME_INFORMATION",
        "IRP_MJ_DIRECTORY_CONTROL",        "IRP_MJ_FILE_SYSTEM_CONTROL",
        "IRP_MJ_DEVICE_CONTROL",           "IRP_MJ_INTERNAL_DEVICE_CONTROL",
        "IRP_MJ_SHUTDOWN",                 "IRP_MJ_LOCK_CONTROL",
        "IRP_MJ_CLEANUP",                  "IRP_MJ_CREATE_MAILSLOT",
        "IRP_MJ_QUERY_SECURITY",           "IRP_MJ_SET_SECURITY",
        "IRP_MJ_POWER",                    "IRP_MJ_SYSTEM_CONTROL",
        "IRP_MJ_DEVICE_CHANGE",            "IRP_MJ_QUERY_QUOTA",
        "IRP_MJ_SET_QUOTA",                "IRP_MJ_PNP"
    };
    if (idx < 28) return kNames[idx];
    return "IRP_MJ_UNKNOWN_" + std::to_string(idx);
}

// Unwraps `/GS` `GsDriverEntry` stub (`sub rsp, 28h; call __security_init_cookie; add rsp, 28h; jmp RealDriverEntry`)
uint32_t unwrap_gs_driver_entry(const PEImage& pe, const ZydisDecoder& dec, uint32_t entry_rva) {
    if (!pe.is_code_rva(entry_rva)) return entry_rva;
    uint32_t cur = entry_rva;
    uint32_t last_call_target = 0;
    int call_count = 0;

    for (int step = 0; step < 18; ++step) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;
        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 16, &insn, ops))) break;

        if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                    last_call_target = *t;
                    ++call_count;
                }
            }
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1 &&
                   ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                    if (call_count <= 2) return *t;
                }
            }
            break;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_RET) {
            if (call_count == 2 && last_call_target != 0 && step <= 12) {
                return last_call_target;
            }
            break;
        }
        cur += insn.length;
    }
    return entry_rva;
}

// Scans both ASCII and UTF-16LE strings in non-code sections for `\Device\...`, `\DosDevices\...`, `\??\...`, and `D:P(...` SDDL
void discover_device_strings(const PEImage& pe, std::vector<DeviceInterfaceLead>& out_leads) {
    std::unordered_set<uint32_t> seen_rvas;

    auto classify_and_record = [&](const std::string& s, uint32_t rva) {
        if (seen_rvas.contains(rva)) return;
        std::string kind;
        if (s.starts_with("\\Device\\") || s.starts_with("\\GLOBAL??\\")) {
            kind = "Device Object";
        } else if (s.starts_with("\\DosDevices\\") || s.starts_with("\\??\\")) {
            kind = "Symbolic Link";
        } else if (s.starts_with("D:P(") && s.find(";;;") != std::string::npos) {
            kind = "SDDL Access-Control String";
        } else {
            return;
        }
        seen_rvas.insert(rva);
        out_leads.push_back(DeviceInterfaceLead{s, kind, rva, 0});
    };

    const auto& raw = pe.raw_bytes();
    for (const auto& sec : pe.sections()) {
        if (sec.raw_size < 8 || sec.raw_offset + sec.raw_size > raw.size()) continue;
        const uint8_t* base = raw.data() + sec.raw_offset;

        // 1. ASCII scan
        for (uint32_t i = 0; i + 6 < sec.raw_size; ++i) {
            if (base[i] != '\\' && base[i] != 'D') continue;
            std::string buf;
            uint32_t j = i;
            while (j < sec.raw_size && buf.size() < 160 && base[j] >= 0x20 && base[j] <= 0x7E) {
                buf.push_back(static_cast<char>(base[j++]));
            }
            if (j < sec.raw_size && base[j] == 0 && buf.size() >= 6) {
                classify_and_record(buf, sec.virtual_address + i);
                i = j;
            }
        }

        // 2. UTF-16LE scan (`L"\\Device\\..."`, `L"\\DosDevices\\..."`, `L"D:P(..."`)
        for (uint32_t i = 0; i + 12 < sec.raw_size; i += 2) {
            if ((base[i] != '\\' && base[i] != 'D') || base[i + 1] != 0) continue;
            std::string buf;
            uint32_t j = i;
            while (j + 1 < sec.raw_size && buf.size() < 160 &&
                   base[j] >= 0x20 && base[j] <= 0x7E && base[j + 1] == 0) {
                buf.push_back(static_cast<char>(base[j]));
                j += 2;
            }
            if (j + 1 < sec.raw_size && base[j] == 0 && base[j + 1] == 0 && buf.size() >= 6) {
                classify_and_record(buf, sec.virtual_address + i);
                i = j;
            }
        }
    }
}

void scan_wdm_dispatch_assignments(
    const PEImage& pe,
    const ZydisDecoder& dec,
    uint32_t func_rva,
    DriverSurfaceReport& drv,
    std::vector<uint32_t>& out_helper_callees) {
    if (!pe.is_code_rva(func_rva)) return;

    const uint32_t unload_off = pe.is_64bit() ? 0x68u : 0x34u;
    const uint32_t major_base = pe.is_64bit() ? 0x70u : 0x38u;
    const uint32_t ptr_sz = pe.pointer_size();

    std::unordered_set<ZydisRegister> drv_obj_regs = { ZYDIS_REGISTER_RCX };
    std::optional<int64_t> drv_rsp_slot;
    std::unordered_map<ZydisRegister, uint32_t> reg_code_rva;

    uint32_t cur = func_rva;
    uint32_t max_forward_target = 0;
    if (auto pit = pe.runtime_functions().find(func_rva); pit != pe.runtime_functions().end()) {
        max_forward_target = pit->second;
    }
    const uint32_t limit = std::max(max_forward_target, func_rva + 0x450u);
    std::unordered_set<uint32_t> seen_slots;
    for (const auto& existing : drv.dispatch_slots) seen_slots.insert(existing.irp_major_index);

    for (int step = 0; step < 240 && cur < limit; ++step) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;
        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 16, &insn, ops))) break;

        if ((insn.meta.category == ZYDIS_CATEGORY_COND_BR || insn.mnemonic == ZYDIS_MNEMONIC_JMP) &&
            insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 br_va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &br_va))) {
                if (auto br_rva = pe.va_to_rva(br_va); br_rva && *br_rva > cur && *br_rva <= func_rva + 0x450u) {
                    max_forward_target = std::max(max_forward_target, *br_rva + 8u);
                }
            }
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH && drv_rsp_slot.has_value()) {
            *drv_rsp_slot += static_cast<int64_t>(ptr_sz);
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB && insn.operand_count_visible >= 2 &&
                   ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   canon_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RSP &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && drv_rsp_slot.has_value()) {
            *drv_rsp_slot += static_cast<int64_t>(ops[1].imm.value.s);
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
            const ZydisRegister dst = canon_gpr64(ops[0].reg.value);
            drv_obj_regs.erase(dst);
            ZyanU64 va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &va))) {
                if (auto rva = pe.va_to_rva(va); rva && pe.is_code_rva(*rva)) {
                    reg_code_rva[dst] = *rva;
                } else {
                    reg_code_rva.erase(dst);
                }
            }
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2) {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const ZydisRegister dst = canon_gpr64(ops[0].reg.value);
                const ZydisRegister src = canon_gpr64(ops[1].reg.value);
                if (drv_obj_regs.contains(src)) drv_obj_regs.insert(dst); else drv_obj_regs.erase(dst);
                if (reg_code_rva.contains(src)) reg_code_rva[dst] = reg_code_rva[src]; else reg_code_rva.erase(dst);
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canon_gpr64(ops[0].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       drv_obj_regs.contains(canon_gpr64(ops[1].reg.value))) {
                drv_rsp_slot = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canon_gpr64(ops[1].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[1].mem.index == ZYDIS_REGISTER_NONE &&
                       drv_rsp_slot.has_value() &&
                       (ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0) == *drv_rsp_slot) {
                const ZydisRegister dst = canon_gpr64(ops[0].reg.value);
                drv_obj_regs.insert(dst);
                reg_code_rva.erase(dst);
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       drv_obj_regs.contains(canon_gpr64(ops[0].mem.base))) {
                uint32_t handler_rva = 0;
                if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    auto rit = reg_code_rva.find(canon_gpr64(ops[1].reg.value));
                    if (rit != reg_code_rva.end()) handler_rva = rit->second;
                } else if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    if (auto rva = pe.va_to_rva(ops[1].imm.value.u); rva && pe.is_code_rva(*rva)) {
                        handler_rva = *rva;
                    }
                }

                if (handler_rva != 0 && ops[0].mem.index == ZYDIS_REGISTER_NONE) {
                    const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                    if (disp == static_cast<int64_t>(unload_off)) {
                        drv.driver_unload_rva = handler_rva;
                    } else if (disp >= static_cast<int64_t>(major_base)) {
                        const uint64_t rel = static_cast<uint64_t>(disp - major_base);
                        if (rel % ptr_sz == 0) {
                            const uint32_t idx = static_cast<uint32_t>(rel / ptr_sz);
                            if (idx < 28 && !seen_slots.contains(idx)) {
                                seen_slots.insert(idx);
                                drv.dispatch_slots.push_back(DriverDispatchSlot{
                                    idx, irp_major_name_for_index(idx), handler_rva, cur
                                });
                            }
                        }
                    }
                }
            }
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1) {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && drv_obj_regs.contains(ZYDIS_REGISTER_RCX)) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                        out_helper_callees.push_back(*t);
                    }
                }
            }
            drv_obj_regs.erase(ZYDIS_REGISTER_RAX);
            drv_obj_regs.erase(ZYDIS_REGISTER_RCX);
            drv_obj_regs.erase(ZYDIS_REGISTER_RDX);
            drv_obj_regs.erase(ZYDIS_REGISTER_R8);
            drv_obj_regs.erase(ZYDIS_REGISTER_R9);
            reg_code_rva.clear();
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) {
            if (cur + insn.length >= max_forward_target) break;
            drv_obj_regs.insert(ZYDIS_REGISTER_RCX);
        }
        cur += insn.length;
    }
}

bool is_plausible_ioctl_code(uint32_t code, bool in_confirmed_ioctl_handler) {
    const uint32_t dev_type = (code >> 16) & 0xFFFFu;
    const uint32_t func_num = (code >> 2) & 0xFFFu;
    if (func_num == 0 || func_num > 0xEFFu) return false;

    // Exclude common NTSTATUS (`0xC000xxxx`, `0x8000xxxx` with tiny status numbers) and magic primes
    if (dev_type >= 0xC000u) return false;
    if (code == 0x01000193u || code == 0x811C9DC5u || code == 0x9E3779B9u) return false;

    const bool is_standard_dev = (dev_type >= 0x0001u && dev_type <= 0x0059u);
    const bool is_vendor_dev   = (dev_type >= 0x8000u && dev_type <= 0xAEFFu &&
                                  !(dev_type == 0x8000u && func_num < 0x100u) &&
                                  !(dev_type == 0x8007u));
    if (in_confirmed_ioctl_handler) {
        return is_standard_dev || (dev_type >= 0x8000u && dev_type <= 0xBFFFu);
    }
    return (is_standard_dev && func_num >= 0x800u) || (is_vendor_dev && func_num >= 0x800u);
}

DecodedIoctl decode_ctl_code(uint32_t code, uint32_t func_rva, uint32_t insn_rva) {
    DecodedIoctl d;
    d.ioctl_code = code;
    d.device_type = (code >> 16) & 0xFFFFu;
    d.function_code = (code >> 2) & 0xFFFu;
    d.handler_func_rva = func_rva;
    d.cmp_insn_rva = insn_rva;

    switch (code & 0x3u) {
        case 0: d.transfer_method = "METHOD_BUFFERED"; break;
        case 1: d.transfer_method = "METHOD_IN_DIRECT"; break;
        case 2: d.transfer_method = "METHOD_OUT_DIRECT"; break;
        case 3: d.transfer_method = "METHOD_NEITHER"; break;
    }
    switch ((code >> 14) & 0x3u) {
        case 0: d.required_access = "FILE_ANY_ACCESS"; break;
        case 1: d.required_access = "FILE_READ_ACCESS"; break;
        case 2: d.required_access = "FILE_WRITE_ACCESS"; break;
        case 3: d.required_access = "FILE_READ_WRITE_ACCESS"; break;
    }

    if (d.transfer_method == "METHOD_NEITHER") {
        d.risk_note = "HIGH RISK: Raw user-mode Type3InputBuffer / UserBuffer pointers passed without I/O Manager buffering (requires ProbeForRead/Write + SEH)";
    } else if (d.required_access == "FILE_ANY_ACCESS") {
        d.risk_note = "AUDIT: Callable by any handle opened without specific READ/WRITE access bits";
    } else {
        d.risk_note = "Buffered / MDL-mapped I/O transfer with explicit handle access requirement";
    }
    return d;
}

void scan_function_for_ioctls(
    const PEImage& pe,
    const ZydisDecoder& dec,
    uint32_t func_rva,
    uint32_t func_end_rva,
    bool in_confirmed_handler,
    std::unordered_set<uint32_t>& seen_ioctls,
    std::vector<DecodedIoctl>& out_ioctls,
    std::vector<uint32_t>* out_callees = nullptr) {
    uint32_t cur = func_rva;
    uint32_t max_forward_target = 0;
    if (auto pit = pe.runtime_functions().find(func_rva); pit != pe.runtime_functions().end()) {
        max_forward_target = pit->second;
    }
    const uint32_t limit = std::max(max_forward_target, std::min(func_end_rva, func_rva + 0x500u));
    std::optional<uint32_t> base_sub_ioctl;

    for (int step = 0; step < 260 && cur < limit; ++step) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;
        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, limit - cur), &insn, ops))) break;

        if ((insn.meta.category == ZYDIS_CATEGORY_COND_BR || insn.mnemonic == ZYDIS_MNEMONIC_JMP) &&
            insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 br_va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &br_va))) {
                if (auto br_rva = pe.va_to_rva(br_va); br_rva && *br_rva > cur && *br_rva <= func_rva + 0x500u) {
                    max_forward_target = std::max(max_forward_target, *br_rva + 8u);
                }
            }
        }

        if ((insn.mnemonic == ZYDIS_MNEMONIC_CMP || insn.mnemonic == ZYDIS_MNEMONIC_SUB) &&
            insn.operand_count_visible >= 2 && ops[0].size == 32 &&
            ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const uint32_t imm = static_cast<uint32_t>(ops[1].imm.value.u);
            if (is_plausible_ioctl_code(imm, in_confirmed_handler)) {
                if (!seen_ioctls.contains(imm)) {
                    seen_ioctls.insert(imm);
                    out_ioctls.push_back(decode_ctl_code(imm, func_rva, cur));
                }
                if (insn.mnemonic == ZYDIS_MNEMONIC_SUB) {
                    base_sub_ioctl = imm;
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB && base_sub_ioctl.has_value() &&
                       imm > 0 && imm <= 0x80u && (imm % 4u == 0 || imm <= 0x20u)) {
                // MSVC switch binary/linear lowering (`sub ecx, IOCTL_A; jz ...; sub ecx, (IOCTL_B - IOCTL_A); jz ...`)
                const uint32_t next_code = *base_sub_ioctl + imm;
                if (is_plausible_ioctl_code(next_code, in_confirmed_handler)) {
                    base_sub_ioctl = next_code;
                    if (!seen_ioctls.contains(next_code)) {
                        seen_ioctls.insert(next_code);
                        out_ioctls.push_back(decode_ctl_code(next_code, func_rva, cur));
                    }
                }
            }
        } else if (out_callees && insn.mnemonic == ZYDIS_MNEMONIC_CALL &&
                   insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                    out_callees->push_back(*t);
                }
            }
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) {
            if (cur + insn.length >= max_forward_target) break;
        }
        cur += insn.length;
    }
}

struct ImportCapRule {
    const char* api_prefix;
    const char* category;
    const char* capability;
};

constexpr ImportCapRule kImportRules[] = {
    // Kernel & Physical Memory / Process Primitives
    {"MmMapIoSpace",                   "Kernel & Physical Memory", "Maps physical memory ranges into kernel virtual space"},
    {"ZwMapViewOfSection",             "Kernel & Physical Memory", "Maps section object view (kernel/physical section access)"},
    {"MmCopyVirtualMemory",            "Kernel & Physical Memory", "Cross-process kernel virtual memory copy"},
    {"KeStackAttachProcess",           "Kernel & Physical Memory", "Attaches thread to target process address space"},
    {"ObRegisterCallbacks",            "Kernel & Process Callbacks", "Registers kernel handle-operation protection callbacks"},
    {"PsSetCreateProcessNotifyRoutine","Kernel & Process Callbacks", "Registers system-wide process creation telemetry callback"},
    {"PsSetLoadImageNotifyRoutine",    "Kernel & Process Callbacks", "Registers system-wide image/DLL/driver load callback"},
    {"CmRegisterCallback",             "Kernel & Process Callbacks", "Registers kernel Registry filtering callback"},
    {"IoCreateDeviceSecure",           "Driver & Device Surface",   "Creates WDM device object with explicit SDDL ACL"},
    {"WdmlibIoCreateDeviceSecure",     "Driver & Device Surface",   "Creates WDM device object with explicit SDDL ACL"},
    {"IoCreateDevice",                 "Driver & Device Surface",   "Creates WDM device object (requires explicit ACL review)"},
    {"IoCreateSymbolicLink",           "Driver & Device Surface",   "Exposes kernel device symbolic link to user mode"},
    {"MmGetSystemRoutineAddress",      "Dynamic API Resolution",    "Dynamically resolves exported kernel executive routine"},

    // User-Mode Process, Memory & Injection Primitives
    {"VirtualAllocEx",                 "Process & Thread Memory",   "Allocates virtual memory in remote process"},
    {"WriteProcessMemory",             "Process & Thread Memory",   "Writes memory in remote process"},
    {"ReadProcessMemory",              "Process & Thread Memory",   "Reads memory from remote process"},
    {"VirtualProtect",                 "Process & Thread Memory",   "Modifies virtual memory page protection flags"},
    {"CreateRemoteThread",             "Process & Thread Memory",   "Spawns execution thread in remote process"},
    {"NtQueueApcThread",               "Process & Thread Memory",   "Queues Asynchronous Procedure Call (APC) to thread"},
    {"SetWindowsHookEx",               "Process & Thread Memory",   "Installs Win32 message/input hook procedure"},
    {"OpenProcess",                    "Process & Thread Memory",   "Acquires process handle for cross-process operations"},

    // Service & Driver Lifecycle
    {"OpenSCManager",                  "Driver & Service Control",  "Opens Windows Service Control Manager (SCM)"},
    {"CreateService",                  "Driver & Service Control",  "Registers Windows service or kernel driver"},
    {"StartService",                   "Driver & Service Control",  "Starts Windows service or kernel driver"},
    {"NtLoadDriver",                   "Driver & Service Control",  "Invokes native NT kernel driver load syscall"},
    {"DeviceIoControl",                "Driver & Device Surface",   "Dispatches user-mode IOCTL request to device driver"},

    // Dynamic Resolution & Environment / Debugger Telemetry
    {"GetProcAddress",                 "Dynamic API Resolution",    "Resolves module export dynamically at runtime"},
    {"LoadLibrary",                    "Dynamic API Resolution",    "Loads PE module dynamically at runtime"},
    {"LdrLoadDll",                     "Dynamic API Resolution",    "Loads PE module via native loader"},
    {"IsDebuggerPresent",              "Environment & Telemetry",   "Queries PEB BeingDebugged flag"},
    {"CheckRemoteDebuggerPresent",     "Environment & Telemetry",   "Queries remote debug port presence"},
    {"NtQueryInformationProcess",      "Environment & Telemetry",   "Queries native process debug/telemetry information"},
    {"NtQuerySystemInformation",       "Environment & Telemetry",   "Enumerates native system/module/handle state"},

    // Network & Crypto
    {"WinHttpOpen",                    "Network & IPC",             "Initializes WinHTTP client session"},
    {"InternetOpen",                   "Network & IPC",             "Initializes WinINet client session"},
    {"WSAStartup",                     "Network & IPC",             "Initializes Winsock TCP/UDP socket stack"},
    {"BCrypt",                         "Cryptography & Hashing",    "Invokes Windows CNG cryptographic primitive"},
    {"CryptAcquireContext",            "Cryptography & Hashing",    "Invokes Windows CryptoAPI provider"},

    // Kernel Driver Frameworks (KMDF/WDF & Filesystem Minifilter)
    {"WdfVersionBind",                 "Kernel Framework (KMDF)",   "Binds KMDF WDF driver framework runtime"},
    {"WdfDriverCreate",                "Kernel Framework (KMDF)",   "Creates WDF driver object and registers EvtDriver callbacks"},
    {"WdfDeviceCreate",                "Kernel Framework (KMDF)",   "Creates WDF device object and I/O interface"},
    {"WdfIoQueueCreate",               "Kernel Framework (KMDF)",   "Creates WDF I/O dispatch queue (EvtIoDeviceControl)"},
    {"FltRegisterFilter",              "Kernel Minifilter (FltMgr)","Registers filesystem minifilter callback array"},
    {"FltStartFiltering",              "Kernel Minifilter (FltMgr)","Activates filesystem minifilter I/O interception"},
    {"FltCreateCommunicationPort",     "Kernel Minifilter (FltMgr)","Opens user-to-kernel minifilter communication port"},

    // Kernel Integrity, Object/Process/Image/Registry Callbacks & Telemetry
    {"ObRegisterCallbacks",            "Kernel Integrity & Callbacks","Registers kernel object handle creation/duplication callbacks"},
    {"PsSetCreateProcessNotifyRoutine","Kernel Integrity & Callbacks","Registers kernel process creation/termination callback"},
    {"PsSetLoadImageNotifyRoutine",    "Kernel Integrity & Callbacks","Registers kernel image/module load notification callback"},
    {"PsSetCreateThreadNotifyRoutine", "Kernel Integrity & Callbacks","Registers kernel thread creation/termination callback"},
    {"CmRegisterCallback",             "Kernel Integrity & Callbacks","Registers kernel registry configuration callback"},
    {"KeRegisterBugCheckCallback",     "Kernel Integrity & Callbacks","Registers kernel bugcheck telemetry callback"},
    {"KeStackAttachProcess",           "Kernel Memory & Process",   "Attaches kernel thread to target process address space"},
    {"MmCopyVirtualMemory",            "Kernel Memory & Process",   "Copies virtual memory across process address spaces"},
    {"MmGetSystemRoutineAddress",      "Kernel Dynamic Resolution", "Dynamically resolves kernel export by UNICODE_STRING name"},
    {"EtwRegister",                    "Kernel Telemetry (ETW)",    "Registers Event Tracing for Windows (ETW) telemetry provider"}
};

std::string wide_to_utf8_sec(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

void inspect_authenticode_signature(const std::filesystem::path& file_path, bool has_blob, AuthenticodeInfo& out) {
    out.has_signature_blob = has_blob;
    if (file_path.empty() || !std::filesystem::exists(file_path)) {
        out.trust_summary = has_blob ? "Embedded Signature Blob (In-Memory)" : "Unsigned Binary";
        return;
    }

    const std::wstring wpath = file_path.wstring();

    // 1. Cryptographic chain verification via WinVerifyTrust (offline / cache-only for deterministic latency)
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wpath.c_str();

    WINTRUST_DATA wt_data{};
    wt_data.cbStruct = sizeof(wt_data);
    wt_data.dwUIChoice = WTD_UI_NONE;
    wt_data.fdwRevocationChecks = WTD_REVOCATION_CHECK_NONE;
    wt_data.dwUnionChoice = WTD_CHOICE_FILE;
    wt_data.pFile = &file_info;
    wt_data.dwStateAction = WTD_STATEACTION_VERIFY;
    wt_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &action, &wt_data);
    wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wt_data);

    out.wintrust_status_code = static_cast<uint32_t>(status);
    out.wintrust_verified = (status == ERROR_SUCCESS);
    if (status == ERROR_SUCCESS) {
        out.trust_summary = "Verified Authenticode Chain (WinVerifyTrust OK)";
    } else if (status == static_cast<LONG>(TRUST_E_NOSIGNATURE)) {
        out.trust_summary = has_blob ? "Signature Present (Unrecognized Format)" : "Unsigned Binary";
    } else if (status == static_cast<LONG>(CERT_E_EXPIRED)) {
        out.trust_summary = "Signed (Certificate Expired)";
    } else if (status == static_cast<LONG>(CERT_E_UNTRUSTEDROOT)) {
        out.trust_summary = "Signed (Untrusted / Test Root CA)";
    } else {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "Signature Verification Failed (0x%08X)", static_cast<uint32_t>(status));
        out.trust_summary = buf;
    }

    // 2. Extract PKCS#7 signer certificate subject & issuer CN via CryptQueryObject
    DWORD enc = 0, content_type = 0, fmt_type = 0;
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    if (CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wpath.c_str(),
            CERT_QUERY_CONTENT_FLAG_ALL,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0, &enc, &content_type, &fmt_type, &store, &msg, nullptr)) {
        out.has_signature_blob = true;
        DWORD signer_info_sz = 0;
        if (msg && CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_info_sz) && signer_info_sz > 0) {
            std::vector<uint8_t> si_buf(signer_info_sz);
            if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, si_buf.data(), &signer_info_sz)) {
                const auto* si = reinterpret_cast<const CMSG_SIGNER_INFO*>(si_buf.data());
                if (si->HashAlgorithm.pszObjId) {
                    const std::string oid = si->HashAlgorithm.pszObjId;
                    if (oid == szOID_NIST_sha256) out.digest_algorithm = "SHA-256";
                    else if (oid == szOID_OIWSEC_sha1) out.digest_algorithm = "SHA-1";
                    else if (oid == szOID_NIST_sha384) out.digest_algorithm = "SHA-384";
                    else out.digest_algorithm = oid;
                }
                if (store) {
                    CERT_INFO ci{};
                    ci.Issuer = si->Issuer;
                    ci.SerialNumber = si->SerialNumber;
                    if (PCCERT_CONTEXT cert = CertFindCertificateInStore(
                            store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr)) {
                        wchar_t name_buf[256]{};
                        if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name_buf, 256) > 1) {
                            out.signer_subject = wide_to_utf8_sec(name_buf);
                        }
                        if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, nullptr, name_buf, 256) > 1) {
                            out.signer_issuer = wide_to_utf8_sec(name_buf);
                        }
                        CertFreeCertificateContext(cert);
                    }
                }
            }
        }
        if (msg) CryptMsgClose(msg);
        if (store) CertCloseStore(store, 0);
    }
}

} // namespace

void SecuritySurfaceAnalyzer::analyze(const PEImage& pe, AnalysisSession& session) {
    auto& sec = session.model.security;
    sec = SecuritySurfaceReport{};
    sec.evaluated = true;

    const auto& raw = pe.raw_bytes();
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return;
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) > raw.size()) return;

    IMAGE_FILE_HEADER file_hdr{};
    std::memcpy(&file_hdr, raw.data() + nt_off + sizeof(uint32_t), sizeof(file_hdr));
    const size_t opt_off = nt_off + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);

    uint16_t subsystem = 0;
    uint16_t dll_chars = 0;
    uint32_t hdr_checksum = 0;
    IMAGE_DATA_DIRECTORY dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};

    if (pe.is_64bit() && opt_off + sizeof(IMAGE_OPTIONAL_HEADER64) <= raw.size()) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, raw.data() + opt_off, sizeof(opt));
        subsystem = opt.Subsystem;
        dll_chars = opt.DllCharacteristics;
        hdr_checksum = opt.CheckSum;
        const uint32_t n = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < n; ++i) dirs[i] = opt.DataDirectory[i];
    } else if (!pe.is_64bit() && opt_off + sizeof(IMAGE_OPTIONAL_HEADER32) <= raw.size()) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, raw.data() + opt_off, sizeof(opt));
        subsystem = opt.Subsystem;
        dll_chars = opt.DllCharacteristics;
        hdr_checksum = opt.CheckSum;
        const uint32_t n = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        for (uint32_t i = 0; i < n; ++i) dirs[i] = opt.DataDirectory[i];
    }

    sec.dll_characteristics = dll_chars;
    sec.pe_checksum_header = hdr_checksum;
    sec.pe_checksum_computed = compute_pe_checksum(raw);
    sec.driver.pe_subsystem = subsystem;
    sec.driver.raw_entry_rva = pe.entry_point_rva();

    // -------------------------------------------------------------------------
    // 1. Section Permissions, Entropy & Overlay Diagnostics
    // -------------------------------------------------------------------------
    uint64_t max_raw_end = 0;
    std::vector<std::string> rwx_section_names;
    std::vector<std::string> high_entropy_exec_names;

    for (const auto& s : pe.sections()) {
        SectionSecurityInfo ssi;
        ssi.name = s.name;
        ssi.virtual_address = s.virtual_address;
        ssi.virtual_size = s.virtual_size;
        ssi.raw_size = s.raw_size;

        std::string perms;
        perms.push_back(s.is_readable() ? 'R' : '-');
        perms.push_back(s.is_writable() ? 'W' : '-');
        perms.push_back(s.is_executable() ? 'X' : '-');
        ssi.permissions = perms;
        ssi.is_rwx = (s.is_writable() && s.is_executable());

        if (s.raw_size > 0 && static_cast<size_t>(s.raw_offset) + s.raw_size <= raw.size()) {
            ssi.shannon_entropy = compute_shannon_entropy(raw.data() + s.raw_offset, s.raw_size);
            max_raw_end = std::max<uint64_t>(max_raw_end, static_cast<uint64_t>(s.raw_offset) + s.raw_size);
        }
        ssi.is_high_entropy = (ssi.shannon_entropy >= 7.20 && s.raw_size >= 512);
        if (ssi.is_rwx) rwx_section_names.push_back(s.name);
        if (ssi.is_high_entropy && s.is_executable()) high_entropy_exec_names.push_back(s.name);

        sec.sections.push_back(std::move(ssi));
    }

    // Account for Authenticode certificate table at end of file when computing unattributed overlay size
    const uint32_t cert_file_off = dirs[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
    const uint32_t cert_size = dirs[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
    if (cert_file_off > 0 && cert_size > 0 && static_cast<uint64_t>(cert_file_off) + cert_size <= raw.size()) {
        sec.has_embedded_authenticode = true;
        sec.authenticode_size = cert_size;
        max_raw_end = std::max<uint64_t>(max_raw_end, static_cast<uint64_t>(cert_file_off) + cert_size);
    }
    if (raw.size() > max_raw_end && max_raw_end > 0) {
        sec.overlay_bytes = raw.size() - max_raw_end;
    }

    // -------------------------------------------------------------------------
    // 2. Parse Load Config (/GS Cookie, GuardCF Table) & Debug CET + TLS Callbacks
    // -------------------------------------------------------------------------
    uint64_t security_cookie_va = 0;
    uint64_t guard_cf_table_va = 0;
    uint64_t guard_cf_count = 0;
    uint32_t guard_flags = 0;

    const auto& lc_dir = dirs[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (lc_dir.VirtualAddress != 0 && lc_dir.Size >= 64) {
        if (const uint8_t* lcp = pe.ptr_at_rva(lc_dir.VirtualAddress, std::min<size_t>(lc_dir.Size, 64))) {
            uint32_t actual_sz = 0;
            std::memcpy(&actual_sz, lcp, sizeof(uint32_t));
            const size_t safe_sz = std::min<size_t>(actual_sz, lc_dir.Size);
            if (pe.is_64bit() && pe.is_valid_rva(lc_dir.VirtualAddress, safe_sz)) {
                IMAGE_LOAD_CONFIG_DIRECTORY64 lc64{};
                std::memcpy(&lc64, pe.ptr_at_rva(lc_dir.VirtualAddress, safe_sz),
                            std::min(sizeof(lc64), safe_sz));
                security_cookie_va = lc64.SecurityCookie;
                guard_cf_table_va = lc64.GuardCFFunctionTable;
                guard_cf_count = lc64.GuardCFFunctionCount;
                guard_flags = lc64.GuardFlags;
            } else if (!pe.is_64bit() && pe.is_valid_rva(lc_dir.VirtualAddress, safe_sz)) {
                IMAGE_LOAD_CONFIG_DIRECTORY32 lc32{};
                std::memcpy(&lc32, pe.ptr_at_rva(lc_dir.VirtualAddress, safe_sz),
                            std::min(sizeof(lc32), safe_sz));
                security_cookie_va = lc32.SecurityCookie;
                guard_cf_table_va = lc32.GuardCFFunctionTable;
                guard_cf_count = lc32.GuardCFFunctionCount;
                guard_flags = lc32.GuardFlags;
            }
        }
    }

    // Check Debug Directory Type 20 (`IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`) for `/CETCOMPAT`
    bool has_cet_compat = false;
    const auto& dbg_dir = dirs[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbg_dir.VirtualAddress != 0 && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const size_t n_dbg = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
        for (size_t i = 0; i < n_dbg; ++i) {
            const uint32_t entry_rva = dbg_dir.VirtualAddress + static_cast<uint32_t>(i * sizeof(IMAGE_DEBUG_DIRECTORY));
            if (const uint8_t* dp = pe.ptr_at_rva(entry_rva, sizeof(IMAGE_DEBUG_DIRECTORY))) {
                IMAGE_DEBUG_DIRECTORY dd{};
                std::memcpy(&dd, dp, sizeof(dd));
                if (dd.Type == 20 /*IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS*/ && dd.AddressOfRawData != 0) {
                    if (auto ex_flags = pe.read_u32(dd.AddressOfRawData)) {
                        if ((*ex_flags & 0x0001u) != 0) has_cet_compat = true;
                    }
                }
            }
        }
    }

    // Parse TLS Directory Callbacks
    const auto& tls_dir = dirs[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir.VirtualAddress != 0) {
        uint64_t cb_array_va = 0;
        if (pe.is_64bit() && pe.is_valid_rva(tls_dir.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64))) {
            IMAGE_TLS_DIRECTORY64 tls64{};
            std::memcpy(&tls64, pe.ptr_at_rva(tls_dir.VirtualAddress, sizeof(tls64)), sizeof(tls64));
            cb_array_va = tls64.AddressOfCallBacks;
        } else if (!pe.is_64bit() && pe.is_valid_rva(tls_dir.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY32))) {
            IMAGE_TLS_DIRECTORY32 tls32{};
            std::memcpy(&tls32, pe.ptr_at_rva(tls_dir.VirtualAddress, sizeof(tls32)), sizeof(tls32));
            cb_array_va = tls32.AddressOfCallBacks;
        }
        if (auto cb_arr_rva = pe.va_to_rva(cb_array_va)) {
            for (uint32_t idx = 0; idx < 32; ++idx) {
                auto cb_rva = pe.read_ptr_as_rva(*cb_arr_rva + idx * pe.pointer_size());
                if (!cb_rva || *cb_rva == 0) break;
                if (pe.is_code_rva(*cb_rva)) {
                    sec.tls_callback_rvas.push_back(*cb_rva);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Populate Mitigation Findings (Metadata Claim vs Structural Evidence vs Enforcement)
    // -------------------------------------------------------------------------
    {
        const bool dyn_base = (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
        const bool high_ent = (dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0;
        const bool relocs_stripped = (file_hdr.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) != 0;
        const bool has_relocs = pe.has_relocations() && !relocs_stripped;

        MitigationFinding mf;
        mf.name = "ASLR & High-Entropy VA";
        mf.metadata_claim = std::string("DYNAMIC_BASE=") + (dyn_base ? "1" : "0") +
                            ", HIGH_ENTROPY_VA=" + (high_ent ? "1" : "0");
        mf.structural_evidence = has_relocs
                                     ? ".reloc fixup table present and RELOCS_STRIPPED=0"
                                     : "Base relocations absent or IMAGE_FILE_RELOCS_STRIPPED=1";
        mf.enforcement_note = "OS loader rebases image only when DYNAMIC_BASE is set AND valid relocations exist.";
        if (dyn_base && has_relocs) {
            mf.status = (pe.is_64bit() && !high_ent) ? "Enabled (32-bit Entropy)" : "Enabled (Verified)";
        } else if (dyn_base && !has_relocs) {
            mf.status = "Metadata Only (Broken: No .reloc)";
            mf.is_warning = true;
        } else {
            mf.status = "Disabled / Absent";
            mf.is_warning = true;
        }
        sec.mitigations.push_back(std::move(mf));
    }

    {
        const bool cfg_flag = (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
        const bool has_cfg_tbl = (guard_cf_table_va != 0 && guard_cf_count > 0);
        MitigationFinding mf;
        mf.name = "Control Flow Guard (CFG)";
        mf.metadata_claim = std::string("GUARD_CF=") + (cfg_flag ? "1" : "0") +
                            (guard_flags ? (" (GuardFlags=" + format_rva_hex(guard_flags) + ")") : "");
        mf.structural_evidence = has_cfg_tbl
                                     ? ("LoadConfig GuardCFFunctionTable present (" + std::to_string(guard_cf_count) + " guarded targets)")
                                     : "No GuardCFFunctionTable in LoadConfig";
        mf.enforcement_note = "Indirect-call bitmap enforcement depends on Windows CFG loader policy at runtime.";
        if (cfg_flag && has_cfg_tbl) {
            mf.status = "Enabled (Verified)";
        } else if (cfg_flag) {
            mf.status = "Metadata Only (Empty CFG Table)";
            mf.is_warning = true;
        } else {
            mf.status = "Disabled / Absent";
        }
        sec.mitigations.push_back(std::move(mf));
    }

    {
        const auto cookie_rva = pe.va_to_rva(security_cookie_va);
        const bool cookie_ok = cookie_rva.has_value() && pe.is_rdata_or_data_rva(*cookie_rva);
        MitigationFinding mf;
        mf.name = "Stack Buffer Security (/GS)";
        mf.metadata_claim = security_cookie_va != 0 ? "LoadConfig.SecurityCookie declared" : "No SecurityCookie in LoadConfig";
        mf.structural_evidence = cookie_ok
                                     ? ("SecurityCookie points to data RVA " + format_rva_hex(*cookie_rva))
                                     : "No writable .data SecurityCookie slot verified";
        mf.enforcement_note = "Indicates /GS instrumentation was linked; individual leaf/no-buffer functions may omit stack checks.";
        mf.status = cookie_ok ? "Enabled (Verified)" : "Disabled / Absent";
        mf.is_warning = !cookie_ok;
        sec.mitigations.push_back(std::move(mf));
    }

    {
        const bool nx = (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
        MitigationFinding mf;
        mf.name = "DEP / NX Compatibility";
        mf.metadata_claim = std::string("NX_COMPAT=") + (nx ? "1" : "0");
        mf.structural_evidence = pe.is_64bit() ? "64-bit PE32+ image" : "32-bit PE32 image";
        mf.enforcement_note = "Windows enforces hardware NX unconditionally on 64-bit processes unless overridden by RWX allocations.";
        mf.status = nx ? "Enabled (Verified)" : "Disabled / Absent";
        mf.is_warning = !nx;
        sec.mitigations.push_back(std::move(mf));
    }

    {
        MitigationFinding mf;
        mf.name = "CET Hardware Shadow Stack";
        mf.metadata_claim = has_cet_compat ? "IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT=1" : "No CET_COMPAT debug entry";
        mf.structural_evidence = has_cet_compat ? "Debug Directory Type 20 opt-in verified" : "Absent";
        mf.enforcement_note = "Metadata opt-in only; runtime shadow-stack enforcement requires CET-capable CPU and OS process policy.";
        mf.status = has_cet_compat ? "Enabled (Metadata Opt-In)" : "Disabled / Absent";
        sec.mitigations.push_back(std::move(mf));
    }

    {
        MitigationFinding mf;
        mf.name = "Section W^X & HVCI Readiness";
        mf.metadata_claim = rwx_section_names.empty()
                                ? "Zero static RWX sections declared"
                                : (std::to_string(rwx_section_names.size()) + " static RWX section(s) declared");
        if (!rwx_section_names.empty()) {
            std::string joined;
            for (size_t i = 0; i < rwx_section_names.size(); ++i) {
                if (i > 0) joined += ", ";
                joined += rwx_section_names[i];
            }
            mf.structural_evidence = "MEM_WRITE | MEM_EXECUTE on section(s): " + joined;
            mf.status = "Security Finding (Static RWX)";
            mf.is_warning = true;
        } else if (!high_entropy_exec_names.empty()) {
            mf.structural_evidence = "No static RWX, but high-entropy (>=7.20) executable section detected (possible packing)";
            mf.status = "Audit (High-Entropy Code)";
            mf.is_warning = true;
        } else {
            mf.structural_evidence = "All executable sections are non-writable (W^X clean)";
            mf.status = "Clean (W^X Verified)";
        }
        mf.enforcement_note = "Static RWX is a memory-safety finding and potential HVCI risk, not standalone proof of HVCI rejection (which also depends on dynamic NonPagedPoolExecute allocations and active WDAC/HVCI policy).";
        sec.mitigations.push_back(std::move(mf));
    }

    {
        inspect_authenticode_signature(pe.file_path(), sec.has_embedded_authenticode, sec.authenticode);
        MitigationFinding mf;
        mf.name = "Authenticode & Pre-Entry TLS";
        mf.metadata_claim = sec.authenticode.has_signature_blob
                                ? ("PKCS#7 embedded (" + std::to_string(sec.authenticode_size) + "B" +
                                   (!sec.authenticode.signer_subject.empty() ? (", Signer: " + sec.authenticode.signer_subject) : "") +
                                   (!sec.authenticode.digest_algorithm.empty() ? (", " + sec.authenticode.digest_algorithm) : "") + ")")
                                : "No embedded WIN_CERTIFICATE table";
        mf.structural_evidence = sec.authenticode.trust_summary + " | " +
                                 (sec.tls_callback_rvas.empty()
                                      ? "0 TLS callbacks"
                                      : (std::to_string(sec.tls_callback_rvas.size()) + " pre-entry TLS callback(s)"));
        mf.enforcement_note = "Verified via WinVerifyTrust (offline cache chain) and PKCS#7 CryptQueryObject; online CRL/OCSP revocation is intentionally skipped for deterministic offline analysis.";
        mf.status = !sec.tls_callback_rvas.empty()
                        ? "Audit (TLS Callbacks Present)"
                        : (sec.authenticode.wintrust_verified
                               ? "Signed (WinTrust Verified)"
                               : (sec.authenticode.has_signature_blob ? "Signed (Unverified / Test CA)" : "Unsigned Binary"));
        mf.is_warning = !sec.tls_callback_rvas.empty();
        sec.mitigations.push_back(std::move(mf));
    }

    // -------------------------------------------------------------------------
    // 4. Multi-Signal Evidence-Based Binary Role & Driver Surface Classification
    // -------------------------------------------------------------------------
    std::set<std::string> import_modules_lower;
    std::set<std::string> imported_apis;
    for (const auto& [_, imp] : pe.imports_by_iat_rva()) {
        import_modules_lower.insert(to_lower_ascii(imp.module_name));
        imported_apis.insert(imp.function_name);
    }

    const bool is_native_subsys = (subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const bool has_ntoskrnl = import_modules_lower.contains("ntoskrnl.exe") ||
                              import_modules_lower.contains("ntkrnlmp.exe") ||
                              import_modules_lower.contains("hal.dll");
    const bool has_wdf      = import_modules_lower.contains("wdfldr.sys") ||
                              imported_apis.contains("WdfVersionBind");
    const bool has_fltmgr   = import_modules_lower.contains("fltmgr.sys") ||
                              imported_apis.contains("FltRegisterFilter");
    const bool has_only_ntdll = (import_modules_lower.size() == 1 && import_modules_lower.contains("ntdll.dll"));

    bool has_kernel_sections = false;
    for (const auto& s : pe.sections()) {
        if (s.name == "INIT" || s.name == "PAGE") has_kernel_sections = true;
    }

    discover_device_strings(pe, sec.driver.device_interfaces);

    bool has_driver_entry_export = false;
    uint32_t exported_driver_entry_rva = 0;
    for (const auto& exp : pe.exports()) {
        if (exp.name == "DriverEntry" || exp.name == "GsDriverEntry") {
            has_driver_entry_export = true;
            exported_driver_entry_rva = exp.rva;
            break;
        }
    }

    // Multi-signal classification — NEVER classify from IMAGE_SUBSYSTEM_NATIVE alone!
    auto& drv = sec.driver;
    if (has_fltmgr) {
        drv.role = BinaryRole::KernelMinifilter;
        drv.role_confidence = 0.97;
        drv.classification_evidence.push_back("Imports fltmgr.sys / FltRegisterFilter filesystem minifilter executive");
    } else if (has_wdf) {
        drv.role = BinaryRole::KernelDriver_WDF;
        drv.role_confidence = 0.96;
        drv.classification_evidence.push_back("Imports WdfLdr.sys / WdfVersionBind KMDF runtime binder");
    } else if (has_ntoskrnl || (is_native_subsys && !has_only_ntdll && (!drv.device_interfaces.empty() || has_driver_entry_export || has_kernel_sections))) {
        drv.role = BinaryRole::KernelDriver_WDM;
        drv.role_confidence = has_ntoskrnl ? 0.97 : 0.86;
        if (has_ntoskrnl) drv.classification_evidence.push_back("Imports kernel executive ntoskrnl.exe / hal.dll");
        if (is_native_subsys) drv.classification_evidence.push_back("OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE (1)");
        if (has_kernel_sections) drv.classification_evidence.push_back("Contains kernel paging sections (INIT / PAGE)");
        if (has_driver_entry_export) drv.classification_evidence.push_back("Exports DriverEntry / GsDriverEntry entrypoint");
        if (!drv.device_interfaces.empty()) drv.classification_evidence.push_back("Contains \\Device\\ or \\DosDevices\\ object namespace strings");
    } else if (is_native_subsys) {
        // Native subsystem WITHOUT kernel executive evidence (e.g., smss.exe / autochk.exe linking ntdll.dll)
        drv.role = BinaryRole::NativeUserModeNT;
        drv.role_confidence = 0.90;
        drv.classification_evidence.push_back("Subsystem is IMAGE_SUBSYSTEM_NATIVE, but zero kernel executive imports (ntoskrnl/WDF/fltmgr) present");
        if (has_only_ntdll) drv.classification_evidence.push_back("Links exclusively against user-mode native ntdll.dll");
    } else {
        drv.role = BinaryRole::UserModePE;
        drv.role_confidence = 0.98;
        drv.classification_evidence.push_back("Standard user-mode PE subsystem (" + std::to_string(subsystem) + ")");
    }

    // -------------------------------------------------------------------------
    // 5. Zydis Pass: DriverEntry Unwrap, IRP Dispatch Table, String Xrefs & IOCTLs + Capabilities
    // -------------------------------------------------------------------------
    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    if (drv.is_kernel_driver() || has_driver_entry_export) {
        drv.real_driver_entry_rva = (exported_driver_entry_rva != 0)
                                        ? exported_driver_entry_rva
                                        : unwrap_gs_driver_entry(pe, dec, pe.entry_point_rva());
        std::vector<uint32_t> helpers;
        scan_wdm_dispatch_assignments(pe, dec, drv.real_driver_entry_rva, drv, helpers);
        if (pe.entry_point_rva() != 0 && pe.entry_point_rva() != drv.real_driver_entry_rva) {
            const uint32_t unwrapped_ep = unwrap_gs_driver_entry(pe, dec, pe.entry_point_rva());
            if (unwrapped_ep != drv.real_driver_entry_rva) {
                scan_wdm_dispatch_assignments(pe, dec, unwrapped_ep, drv, helpers);
            }
        }
        for (uint32_t h : helpers) {
            std::vector<uint32_t> nested;
            scan_wdm_dispatch_assignments(pe, dec, h, drv, nested);
        }
    }

    // Check Device Access-Control Evidence
    drv.uses_io_create_device_secure =
        imported_apis.contains("IoCreateDeviceSecure") ||
        imported_apis.contains("WdmlibIoCreateDeviceSecure") ||
        imported_apis.contains("WdfDeviceInitAssignSDDLString");
    drv.uses_unsecured_io_create_device = imported_apis.contains("IoCreateDevice");

    bool has_sddl_string = false;
    for (const auto& di : drv.device_interfaces) {
        if (di.kind.find("SDDL") != std::string::npos) has_sddl_string = true;
    }

    if (drv.uses_io_create_device_secure || has_sddl_string) {
        drv.access_control_summary = "Explicit SDDL device ACL evidence present (IoCreateDeviceSecure / SDDL string)";
    } else if (drv.uses_unsecured_io_create_device) {
        drv.access_control_summary = "FINDING: Imports IoCreateDevice without IoCreateDeviceSecure or SDDL string; verify device DACL restricts unprivileged user-mode handles";
    } else if (drv.is_kernel_driver()) {
        drv.access_control_summary = "No direct WDM IoCreateDevice import observed (review WDF default ACL or callback-only surface)";
    } else {
        drv.access_control_summary = "N/A (Non-driver image)";
    }

    // Map device string RVAs for quick code Xref resolution
    std::unordered_map<uint32_t, size_t> dev_str_by_rva;
    for (size_t i = 0; i < drv.device_interfaces.size(); ++i) {
        dev_str_by_rva[drv.device_interfaces[i].string_rva] = i;
    }

    // Decode IOCTLs inside confirmed IRP_MJ_DEVICE_CONTROL (14) / IRP_MJ_INTERNAL_DEVICE_CONTROL (15) handlers + direct callees
    std::unordered_set<uint32_t> seen_ioctls;
    for (const auto& slot : drv.dispatch_slots) {
        if (slot.irp_major_index == 14 || slot.irp_major_index == 15) {
            std::vector<uint32_t> ioctl_callees;
            scan_function_for_ioctls(pe, dec, slot.handler_rva, slot.handler_rva + 0x500u,
                                     true, seen_ioctls, drv.ioctls, &ioctl_callees);
            for (uint32_t callee : ioctl_callees) {
                scan_function_for_ioctls(pe, dec, callee, callee + 0x400u,
                                         true, seen_ioctls, drv.ioctls, nullptr);
            }
        }
    }

    // Walk all analyzed functions to collect RVA-cited Capability Findings + Device String Xrefs + fallback IOCTLs
    std::set<std::pair<std::string, uint32_t>> emitted_caps;
    auto add_cap = [&](const std::string& cat, const std::string& cap, const std::string& status,
                       uint32_t fn_rva, uint32_t insn_rva, double conf, const std::string& ev) {
        if (emitted_caps.insert({cap, fn_rva}).second) {
            sec.capabilities.push_back(CapabilityFinding{cat, cap, status, fn_rva, insn_rva, conf, ev});
        }
    };

    for (const auto& fn : session.model.functions) {
        uint32_t cur = fn.rva;
        const uint32_t limit = std::min(fn.end_rva > fn.rva ? fn.end_rva : (fn.rva + 0x300u), fn.rva + 0x450u);

        if (drv.is_kernel_driver()) {
            scan_function_for_ioctls(pe, dec, fn.rva, limit, false, seen_ioctls, drv.ioctls, nullptr);
        }

        for (int step = 0; step < 220 && cur < limit; ++step) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, limit - cur), &insn, ops))) break;

            // Instruction-level capability sensors
            if (insn.mnemonic == ZYDIS_MNEMONIC_RDTSC || insn.mnemonic == ZYDIS_MNEMONIC_RDTSCP) {
                add_cap("Environment & Telemetry", "Reads CPU timestamp counter (high-res timing / anti-debug delta)",
                        "Observed", fn.rva, cur, 0.95, "Executes RDTSC/RDTSCP @ RVA " + format_rva_hex(cur));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_CPUID) {
                add_cap("Environment & Telemetry", "Queries CPUID feature / hypervisor vendor leaves",
                        "Observed", fn.rva, cur, 0.95, "Executes CPUID @ RVA " + format_rva_hex(cur));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_SYSCALL) {
                add_cap("Direct Syscall Surface", "Executes direct x64 SYSCALL instruction bypassing user-mode API hooks",
                        "Observed", fn.rva, cur, 0.98, "Direct SYSCALL opcode (0F 05) @ RVA " + format_rva_hex(cur));
            }

            // Check RIP-relative device string Xrefs & import CALLs
            for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
                const auto& op = ops[oi];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, pe.image_base() + cur, &va))) {
                        if (auto ref_rva = pe.va_to_rva(va)) {
                            auto dit = dev_str_by_rva.find(*ref_rva);
                            if (dit != dev_str_by_rva.end() && drv.device_interfaces[dit->second].xref_func_rva == 0) {
                                drv.device_interfaces[dit->second].xref_func_rva = fn.rva;
                            }
                        }
                    }
                }
            }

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
                }
                if (target_rva != 0) {
                    if (const auto* imp = pe.resolve_import_target(target_rva)) {
                        for (const auto& rule : kImportRules) {
                            if (imp->function_name.starts_with(rule.api_prefix)) {
                                add_cap(rule.category, rule.capability, "Observed", fn.rva, cur, 0.96,
                                        "Calls " + imp->module_name + "!" + imp->function_name +
                                            " @ RVA " + format_rva_hex(cur));
                                break;
                            }
                        }
                    }
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
    }

    // Fallback: record unreferenced IAT imports that matched security rules (with IAT RVA cited)
    for (const auto& [iat_rva, imp] : pe.imports_by_iat_rva()) {
        for (const auto& rule : kImportRules) {
            if (imp.function_name.starts_with(rule.api_prefix)) {
                bool already_has_callsite = false;
                for (const auto& cf : sec.capabilities) {
                    if (cf.capability == rule.capability && cf.function_rva != 0) {
                        already_has_callsite = true;
                        break;
                    }
                }
                if (!already_has_callsite) {
                    add_cap(rule.category, rule.capability, "Observed (IAT Import)", 0, iat_rva, 0.85,
                            "Imported in IAT (" + imp.module_name + "!" + imp.function_name +
                                ") @ RVA " + format_rva_hex(iat_rva));
                }
                break;
            }
        }
    }

    // Include discovered cryptographic / hash constants from model.constants as RVA-cited capabilities
    for (const auto& nc : session.model.constants) {
        if (nc.meaning.find("FNV") != std::string::npos || nc.meaning.find("hash") != std::string::npos ||
            nc.meaning.find("CRC") != std::string::npos || nc.meaning.find("SHA") != std::string::npos) {
            add_cap("Cryptography & Hashing", "Embeds hash/mixing constant (" + nc.meaning + ")",
                    "Observed", nc.func_rva, nc.instruction_rva, 0.88,
                    "Constant " + nc.value_repr + " @ RVA " + format_rva_hex(nc.instruction_rva));
        }
    }

    // Record discovered WDM IRP_MJ_DEVICE_CONTROL dispatch & METHOD_NEITHER IOCTLs into capabilities summary too
    for (const auto& slot : drv.dispatch_slots) {
        add_cap("Driver & Device Surface",
                "Registers " + slot.irp_major_name + " dispatch handler",
                "Observed", slot.handler_rva, slot.assign_insn_rva, 0.98,
                "DriverObject->MajorFunction[" + std::to_string(slot.irp_major_index) + "] = " +
                    format_rva_hex(slot.handler_rva) + " @ RVA " + format_rva_hex(slot.assign_insn_rva));
    }
    for (const auto& io : drv.ioctls) {
        add_cap("Driver & Device Surface",
                "Handles IOCTL " + format_rva_hex(io.ioctl_code) + " (" + io.transfer_method + ", " + io.required_access + ")",
                "Observed", io.handler_func_rva, io.cmp_insn_rva, 0.94,
                "CTL_CODE dispatch compare @ RVA " + format_rva_hex(io.cmp_insn_rva) + " — " + io.risk_note);
    }

    session.log("[Security] Role: " + format_binary_role(drv.role) + " | " +
                std::to_string(sec.mitigations.size()) + " mitigation audits, " +
                std::to_string(drv.dispatch_slots.size()) + " IRP handlers, " +
                std::to_string(drv.ioctls.size()) + " decoded IOCTLs, " +
                std::to_string(sec.capabilities.size()) + " RVA-cited capabilities.");
}

} // namespace archaeologist
