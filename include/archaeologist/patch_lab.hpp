#pragma once

#include "archaeologist/pe_image.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

struct PatchHunk {
    uint32_t rva = 0;
    std::string description;
    std::vector<uint8_t> expected_original_bytes;
    std::vector<uint8_t> patched_bytes;
};

struct PatchManifest {
    std::string target_file_name;
    std::string original_sha256;
    std::string notes;
    std::vector<PatchHunk> hunks;
};

class ControlledPatchLab {
public:
    static std::string compute_sha256_hex(const std::vector<uint8_t>& data);
    static std::string compute_file_sha256_hex(const std::filesystem::path& file_path, std::string* err = nullptr);

    // Creates an instruction-aligned x86/x64 NOP hunk inside an executable code section
    static bool create_instruction_aligned_nop_hunk(
        const PEImage& pe,
        uint32_t start_rva,
        uint32_t min_bytes,
        const std::string& description,
        PatchHunk& out_hunk,
        std::string* err = nullptr);

    static bool save_manifest(
        const PatchManifest& manifest,
        const std::filesystem::path& json_path,
        std::string* err = nullptr);

    static bool load_manifest(
        const std::filesystem::path& json_path,
        PatchManifest& out_manifest,
        std::string* err = nullptr);

    // Verifies original SHA-256 + original bytes at every RVA, applies hunks, updates PE CheckSum, and writes to `output_pe_path`
    static bool apply_manifest(
        const std::filesystem::path& source_pe_path,
        const PatchManifest& manifest,
        const std::filesystem::path& output_pe_path,
        std::string* err = nullptr);

    // Reverts patched bytes back to `expected_original_bytes`, updates PE CheckSum, and verifies restored SHA-256 == `original_sha256`
    static bool revert_and_verify(
        const std::filesystem::path& patched_pe_path,
        const PatchManifest& manifest,
        const std::filesystem::path& restored_pe_path,
        uint32_t original_header_checksum,
        std::string* err = nullptr);
};

} // namespace archaeologist
