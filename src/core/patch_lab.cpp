#include "archaeologist/patch_lab.hpp"
#include "archaeologist/model.hpp"
#include "archaeologist/security_surface.hpp"

#include <Zydis/Zydis.h>
#include <nlohmann/json.hpp>
#include <windows.h>
#include <bcrypt.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace archaeologist {

namespace {

std::string bytes_to_hex(const std::vector<uint8_t>& b) {
    std::string out;
    out.reserve(b.size() * 2);
    char buf[4];
    for (uint8_t v : b) {
        std::snprintf(buf, sizeof(buf), "%02x", v);
        out += buf;
    }
    return out;
}

bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    if (hex.size() % 2 != 0) return false;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool write_pe_checksum_field(std::vector<uint8_t>& raw_pe, uint32_t new_checksum) {
    if (raw_pe.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_pe.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const size_t checksum_off = static_cast<size_t>(dos->e_lfanew) + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) + 64;
    if (checksum_off + sizeof(uint32_t) > raw_pe.size()) return false;
    std::memcpy(raw_pe.data() + checksum_off, &new_checksum, sizeof(uint32_t));
    return true;
}

} // namespace

std::string ControlledPatchLab::compute_sha256_hex(const std::vector<uint8_t>& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 || !alg) {
        return {};
    }
    uint8_t digest[32]{};
    const NTSTATUS st = BCryptHash(
        alg, nullptr, 0,
        const_cast<PUCHAR>(data.data()),
        static_cast<ULONG>(data.size()),
        digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st < 0) return {};

    return bytes_to_hex(std::vector<uint8_t>(digest, digest + sizeof(digest)));
}

std::string ControlledPatchLab::compute_file_sha256_hex(const std::filesystem::path& file_path, std::string* err) {
    std::ifstream ifs(file_path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        if (err) *err = "Unable to open file for SHA-256: " + file_path.string();
        return {};
    }
    const auto sz = ifs.tellg();
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (sz > 0 && !ifs.read(reinterpret_cast<char*>(buf.data()), sz)) {
        if (err) *err = "Failed reading file bytes for SHA-256: " + file_path.string();
        return {};
    }
    return compute_sha256_hex(buf);
}

bool ControlledPatchLab::create_instruction_aligned_nop_hunk(
    const PEImage& pe,
    uint32_t start_rva,
    uint32_t min_bytes,
    const std::string& description,
    PatchHunk& out_hunk,
    std::string* err) {
    if (!pe.is_code_rva(start_rva) || min_bytes == 0) {
        if (err) *err = "Target RVA is not inside an executable code section.";
        return false;
    }

    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    uint32_t total_len = 0;
    uint32_t cur = start_rva;
    while (total_len < min_bytes) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p || !pe.is_code_rva(cur)) {
            if (err) *err = "Reached invalid/non-code boundary while aligning instructions.";
            return false;
        }
        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 16, &insn, ops)) || insn.length == 0) {
            if (err) *err = "Failed decoding whole x86/x64 instruction at RVA " + format_rva_hex(cur);
            return false;
        }
        total_len += insn.length;
        cur += insn.length;
    }

    const uint8_t* orig_ptr = pe.ptr_at_rva(start_rva, total_len);
    if (!orig_ptr) {
        if (err) *err = "Unable to read instruction bytes at RVA " + format_rva_hex(start_rva);
        return false;
    }

    out_hunk.rva = start_rva;
    out_hunk.description = description;
    out_hunk.expected_original_bytes.assign(orig_ptr, orig_ptr + total_len);
    out_hunk.patched_bytes.assign(total_len, 0x90u); // Instruction-aligned x86/x64 NOP fill
    return true;
}

bool ControlledPatchLab::save_manifest(
    const PatchManifest& manifest,
    const std::filesystem::path& json_path,
    std::string* err) {
    nlohmann::json j;
    j["schema"] = "abi_archaeologist_patch_v1";
    j["target_file_name"] = manifest.target_file_name;
    j["original_sha256"] = manifest.original_sha256;
    j["notes"] = manifest.notes;

    nlohmann::json h_arr = nlohmann::json::array();
    for (const auto& h : manifest.hunks) {
        h_arr.push_back({
            {"rva", format_rva_hex(h.rva)},
            {"description", h.description},
            {"expected_original_hex", bytes_to_hex(h.expected_original_bytes)},
            {"patched_hex", bytes_to_hex(h.patched_bytes)}
        });
    }
    j["hunks"] = std::move(h_arr);

    std::error_code ec;
    if (json_path.has_parent_path()) {
        std::filesystem::create_directories(json_path.parent_path(), ec);
    }
    std::ofstream ofs(json_path, std::ios::binary);
    if (!ofs) {
        if (err) *err = "Failed writing patch manifest: " + json_path.string();
        return false;
    }
    ofs << j.dump(2);
    return true;
}

bool ControlledPatchLab::load_manifest(
    const std::filesystem::path& json_path,
    PatchManifest& out_manifest,
    std::string* err) {
    std::ifstream ifs(json_path);
    if (!ifs) {
        if (err) *err = "Unable to open patch manifest: " + json_path.string();
        return false;
    }
    try {
        const auto j = nlohmann::json::parse(ifs);
        out_manifest = PatchManifest{};
        out_manifest.target_file_name = j.value("target_file_name", "");
        out_manifest.original_sha256 = j.value("original_sha256", "");
        out_manifest.notes = j.value("notes", "");

        if (j.contains("hunks") && j["hunks"].is_array()) {
            for (const auto& hj : j["hunks"]) {
                PatchHunk h;
                const std::string rva_s = hj.value("rva", "0x0");
                h.rva = static_cast<uint32_t>(std::stoul(rva_s, nullptr, 0));
                h.description = hj.value("description", "");
                if (!hex_to_bytes(hj.value("expected_original_hex", ""), h.expected_original_bytes) ||
                    !hex_to_bytes(hj.value("patched_hex", ""), h.patched_bytes) ||
                    h.expected_original_bytes.size() != h.patched_bytes.size() ||
                    h.expected_original_bytes.empty()) {
                    if (err) *err = "Invalid or size-mismatched patch hunk at RVA " + rva_s;
                    return false;
                }
                out_manifest.hunks.push_back(std::move(h));
            }
        }
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("Manifest JSON parse error: ") + ex.what();
        return false;
    }
}

bool ControlledPatchLab::apply_manifest(
    const std::filesystem::path& source_pe_path,
    const PatchManifest& manifest,
    const std::filesystem::path& output_pe_path,
    std::string* err) {
    std::error_code ec;
    if (std::filesystem::exists(output_pe_path, ec) &&
        std::filesystem::equivalent(source_pe_path, output_pe_path, ec)) {
        if (err) *err = "Refusing destructive in-place overwrite of source binary; specify a separate output path.";
        return false;
    }

    PEImage pe;
    if (!pe.load(source_pe_path, err)) return false;

    const std::string actual_sha = compute_sha256_hex(pe.raw_bytes());
    if (!manifest.original_sha256.empty() && actual_sha != manifest.original_sha256) {
        if (err) *err = "Source binary SHA-256 mismatch (expected " + manifest.original_sha256 + ", got " + actual_sha + ")";
        return false;
    }

    std::vector<uint8_t> out_bytes = pe.raw_bytes();
    for (const auto& h : manifest.hunks) {
        if (h.expected_original_bytes.size() != h.patched_bytes.size() || h.patched_bytes.empty()) {
            if (err) *err = "Patch hunk size mismatch at RVA " + format_rva_hex(h.rva);
            return false;
        }
        auto foff = pe.rva_to_file_offset(h.rva);
        if (!foff || *foff + h.patched_bytes.size() > out_bytes.size()) {
            if (err) *err = "Unmapped RVA in patch hunk: " + format_rva_hex(h.rva);
            return false;
        }
        if (std::memcmp(out_bytes.data() + *foff, h.expected_original_bytes.data(), h.expected_original_bytes.size()) != 0) {
            if (err) *err = "Original byte verification failed at RVA " + format_rva_hex(h.rva);
            return false;
        }
        std::memcpy(out_bytes.data() + *foff, h.patched_bytes.data(), h.patched_bytes.size());
    }

    const uint32_t new_cs = SecuritySurfaceAnalyzer::compute_pe_checksum(out_bytes);
    write_pe_checksum_field(out_bytes, new_cs);

    if (output_pe_path.has_parent_path()) {
        std::filesystem::create_directories(output_pe_path.parent_path(), ec);
    }
    std::ofstream ofs(output_pe_path, std::ios::binary);
    if (!ofs || !ofs.write(reinterpret_cast<const char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()))) {
        if (err) *err = "Failed writing patched test binary: " + output_pe_path.string();
        return false;
    }
    return true;
}

bool ControlledPatchLab::revert_and_verify(
    const std::filesystem::path& patched_pe_path,
    const PatchManifest& manifest,
    const std::filesystem::path& restored_pe_path,
    uint32_t original_header_checksum,
    std::string* err) {
    PEImage pe;
    if (!pe.load(patched_pe_path, err)) return false;

    std::vector<uint8_t> out_bytes = pe.raw_bytes();
    for (const auto& h : manifest.hunks) {
        auto foff = pe.rva_to_file_offset(h.rva);
        if (!foff || *foff + h.expected_original_bytes.size() > out_bytes.size()) {
            if (err) *err = "Unmapped RVA while reverting patch hunk: " + format_rva_hex(h.rva);
            return false;
        }
        if (std::memcmp(out_bytes.data() + *foff, h.patched_bytes.data(), h.patched_bytes.size()) != 0) {
            if (err) *err = "Patched byte verification failed at RVA " + format_rva_hex(h.rva);
            return false;
        }
        std::memcpy(out_bytes.data() + *foff, h.expected_original_bytes.data(), h.expected_original_bytes.size());
    }

    write_pe_checksum_field(out_bytes, original_header_checksum);

    const std::string restored_sha = compute_sha256_hex(out_bytes);
    if (!manifest.original_sha256.empty() && restored_sha != manifest.original_sha256) {
        if (err) *err = "Restored binary SHA-256 verification failed (expected " + manifest.original_sha256 + ", got " + restored_sha + ")";
        return false;
    }

    std::error_code ec;
    if (restored_pe_path.has_parent_path()) {
        std::filesystem::create_directories(restored_pe_path.parent_path(), ec);
    }
    std::ofstream ofs(restored_pe_path, std::ios::binary);
    if (!ofs || !ofs.write(reinterpret_cast<const char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()))) {
        if (err) *err = "Failed writing restored binary: " + restored_pe_path.string();
        return false;
    }
    return true;
}

} // namespace archaeologist
