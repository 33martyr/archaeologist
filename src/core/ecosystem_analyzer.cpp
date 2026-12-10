#include "archaeologist/ecosystem_analyzer.hpp"
#include "archaeologist/pipeline.hpp"

#include <Zydis/Zydis.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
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
        case CrossModuleLinkKind::UserToKernelDeviceLink: return "User -> Kernel Device Symlink";
        case CrossModuleLinkKind::UserToKernelIoctl:      return "User DeviceIoControl -> Driver IOCTL";
    }
    return "Cross-Module Link";
}

namespace {

std::string lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string extract_device_leaf(const std::string& raw_path) {
    // Normalizes `\\.\SampleGuardDrv`, `\??\SampleGuardDrv`, `\DosDevices\SampleGuardDrv`, `\Device\SampleGuardDrv` -> `sampleguarddrv`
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
};

struct UserDeviceStringSite {
    std::string raw_string;
    std::string leaf_lower;
    uint32_t string_rva = 0;
    uint32_t func_rva = 0;
};

// Scans a user-mode PE for `\\.\<Device>` strings (ASCII & UTF-16LE) AND `DeviceIoControl(..., dwIoControlCode, ...)` call sites!
void harvest_user_mode_driver_interactions(
    const PEImage& pe,
    const AnalysisSession& session,
    std::vector<UserDeviceStringSite>& out_dev_strings,
    std::vector<UserIoctlCallSite>& out_ioctl_calls,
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

    // 2. Zydis scan over discovered functions for import call sites & `mov edx, <IOCTL>; call DeviceIoControl`
    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    for (const auto& fn : session.model.functions) {
        uint32_t cur = fn.rva;
        const uint32_t limit = std::min(fn.end_rva > fn.rva ? fn.end_rva : (fn.rva + 0x350u), fn.rva + 0x500u);
        std::optional<uint32_t> pending_edx_ioctl;

        for (int step = 0; step < 240 && cur < limit; ++step) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, limit - cur), &insn, ops))) break;

            // Track Win64 2nd argument (`EDX` = `dwIoControlCode` in `DeviceIoControl` / `R10`/`R11`/6th stack arg in `NtDeviceIoControlFile`)
            if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                (ops[0].reg.value == ZYDIS_REGISTER_EDX || ops[0].reg.value == ZYDIS_REGISTER_RDX) &&
                ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                pending_edx_ioctl = static_cast<uint32_t>(ops[1].imm.value.u);
            }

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
                        if (!out_first_import_callsite_by_iat.contains(imp->iat_rva)) {
                            out_first_import_callsite_by_iat[imp->iat_rva] = cur;
                        }
                        if ((imp->function_name == "DeviceIoControl" || imp->function_name == "NtDeviceIoControlFile" ||
                             imp->function_name == "ZwDeviceIoControlFile") && pending_edx_ioctl.has_value()) {
                            out_ioctl_calls.push_back(UserIoctlCallSite{*pending_edx_ioctl, fn.rva, cur});
                        }
                    }
                }
                if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                    pending_edx_ioctl.reset();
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

    // Index kernel driver device symlinks & decoded IOCTL handlers across all loaded driver modules
    std::unordered_map<std::string, std::pair<size_t, uint32_t>> driver_by_device_leaf; // leaf -> (bundle_idx, str_rva)
    std::unordered_map<uint32_t, std::pair<size_t, DecodedIoctl>> driver_by_ioctl_code; // ioctl -> (bundle_idx, ioctl)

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
    }

    std::set<std::string> external_deps;

    // Resolve Cross-Module Links for every module
    for (size_t bi = 0; bi < bundles.size(); ++bi) {
        const auto& src = *bundles[bi];
        const auto& pe = src.pipeline.pe_image();

        std::vector<UserDeviceStringSite> dev_strings;
        std::vector<UserIoctlCallSite> ioctl_calls;
        std::unordered_map<uint32_t, uint32_t> callsite_by_iat;
        harvest_user_mode_driver_interactions(pe, src.session, dev_strings, ioctl_calls, callsite_by_iat);

        // 1. PE Import -> Export Bindings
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
            link.kind = CrossModuleLinkKind::ImportExportSymbol;
            link.from_module = src.file_name;
            link.to_module = dst.file_name;
            link.artifact_name = imp.function_name;
            link.from_rva = src_site;
            link.to_rva = dst_exp_rva;
            link.target_subsystem = attributed_subsys;
            link.evidence = src.file_name + " (" + format_rva_hex(src_site) + ") imports " +
                            dst.file_name + "!" + imp.function_name +
                            (dst_exp_rva ? (" @ export RVA " + format_rva_hex(dst_exp_rva)) : "") +
                            (!attributed_subsys.empty() ? (" [subsystem: " + attributed_subsys + "]") : "");
            out_report.links.push_back(std::move(link));
        }

        // 2. User -> Kernel Device Symbolic Link Matches (`\\.\SampleGuardDrv` -> `\DosDevices\SampleGuardDrv`)
        if (!src.session.model.security.driver.is_kernel_driver()) {
            for (const auto& ds : dev_strings) {
                auto dit = driver_by_device_leaf.find(ds.leaf_lower);
                if (dit != driver_by_device_leaf.end() && dit->second.first != bi) {
                    const auto& dst = *bundles[dit->second.first];
                    CrossModuleLink link;
                    link.kind = CrossModuleLinkKind::UserToKernelDeviceLink;
                    link.from_module = src.file_name;
                    link.to_module = dst.file_name;
                    link.artifact_name = ds.raw_string;
                    link.from_rva = ds.func_rva != 0 ? ds.func_rva : ds.string_rva;
                    link.to_rva = dit->second.second;
                    link.target_subsystem = "DriverEntry / Symbolic Link";
                    link.evidence = src.file_name + " references Win32 device path \"" + ds.raw_string +
                                    "\" (@ " + format_rva_hex(ds.string_rva) + ") exposed by kernel driver " + dst.file_name;
                    out_report.links.push_back(std::move(link));
                }
            }

            // 3. User `DeviceIoControl(dwIoControlCode)` -> Kernel Driver `IRP_MJ_DEVICE_CONTROL` `CTL_CODE`
            for (const auto& ic : ioctl_calls) {
                auto iit = driver_by_ioctl_code.find(ic.ioctl_code);
                if (iit != driver_by_ioctl_code.end() && iit->second.first != bi) {
                    const auto& dst = *bundles[iit->second.first];
                    const auto& kio = iit->second.second;
                    CrossModuleLink link;
                    link.kind = CrossModuleLinkKind::UserToKernelIoctl;
                    link.from_module = src.file_name;
                    link.to_module = dst.file_name;
                    link.artifact_name = "IOCTL " + format_rva_hex(ic.ioctl_code) + " (" + kio.transfer_method + ")";
                    link.from_rva = ic.call_rva;
                    link.to_rva = kio.handler_func_rva;
                    link.target_subsystem = "IRP_MJ_DEVICE_CONTROL";
                    link.evidence = src.file_name + " dispatches DeviceIoControl(" + format_rva_hex(ic.ioctl_code) +
                                    ") @ RVA " + format_rva_hex(ic.call_rva) + " -> handled by " +
                                    dst.file_name + " IRP_MJ_DEVICE_CONTROL @ RVA " +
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
            oss << "    M" << mod_idx[l.from_module] << " -- \"" << l.artifact_name
                << "\" --> M" << mod_idx[l.to_module] << "\n";
        }
    }
    oss << "```\n\n";

    oss << "## 3. RVA-Cited Cross-Binary Bindings (" << rep.links.size() << ")\n\n";
    if (rep.links.empty()) {
        oss << "_No direct cross-module import/export or user-to-kernel IOCTL bindings detected among the supplied binaries._\n";
    } else {
        for (const auto& l : rep.links) {
            oss << "- **[" << format_cross_module_link_kind(l.kind) << "]** `"
                << l.from_module << "` -> `" << l.to_module << "` via **`" << l.artifact_name << "`**\n"
                << "  - Evidence: " << l.evidence << "\n";
        }
    }
    return oss.str();
}

std::string EcosystemAnalyzer::to_json_string(const EcosystemReport& rep) {
    nlohmann::json j;
    j["schema"] = "abi_archaeologist_ecosystem_v1";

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
