#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace archaeologist {

struct SectionInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_offset = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;

    bool is_executable() const;
    bool is_readable() const;
    bool is_writable() const;
};

struct ExportEntry {
    uint32_t rva = 0;
    uint32_t ordinal = 0;
    std::string name;
};

struct ImportEntry {
    uint32_t iat_rva = 0;
    std::string module_name;
    std::string function_name;
    uint16_t ordinal = 0;
    bool by_ordinal = false;
    bool is_delayed = false;
};

class PEImage {
public:
    bool load(const std::filesystem::path& path, std::string* err = nullptr);
    bool load_from_memory(std::vector<uint8_t> bytes, const std::string& virtual_name = "<memory>", std::string* err = nullptr);

    bool is_loaded() const { return loaded_; }
    bool is_64bit() const { return is_64bit_; }
    uint32_t pointer_size() const { return is_64bit_ ? 8u : 4u; }
    uint64_t image_base() const { return image_base_; }
    uint32_t image_size() const { return image_size_; }
    uint32_t entry_point_rva() const { return entry_point_rva_; }
    const std::filesystem::path& file_path() const { return file_path_; }
    const std::string& pdb_path_hint() const { return pdb_path_hint_; }
    const std::vector<uint8_t>& raw_bytes() const { return bytes_; }

    const std::vector<SectionInfo>& sections() const { return sections_; }
    const std::vector<ExportEntry>& exports() const { return exports_; }
    const std::unordered_map<uint32_t, std::string>& exports_by_rva() const { return exports_by_rva_; }
    const std::unordered_map<uint32_t, ImportEntry>& imports_by_iat_rva() const { return imports_by_iat_rva_; }
    const std::unordered_map<uint32_t, uint32_t>& runtime_functions() const { return runtime_functions_; }

    bool has_relocations() const { return !relocated_rvas_.empty(); }
    bool is_relocated_rva(uint32_t rva) const { return relocated_rvas_.contains(rva); }

    bool is_valid_rva(uint32_t rva, size_t len = 1) const;
    bool is_code_rva(uint32_t rva) const;
    bool is_rdata_or_data_rva(uint32_t rva) const;
    const SectionInfo* section_for_rva(uint32_t rva) const;

    std::optional<size_t> rva_to_file_offset(uint32_t rva) const;
    std::optional<uint32_t> va_to_rva(uint64_t va) const;

    const uint8_t* ptr_at_rva(uint32_t rva, size_t min_bytes = 1) const;

    std::optional<uint8_t>  read_u8(uint32_t rva) const;
    std::optional<uint16_t> read_u16(uint32_t rva) const;
    std::optional<uint32_t> read_u32(uint32_t rva) const;
    std::optional<int32_t>  read_i32(uint32_t rva) const;
    std::optional<uint64_t> read_u64(uint32_t rva) const;

    // Reads a pointer-sized VA at `at_rva` and converts it to an image RVA if inside image bounds
    std::optional<uint32_t> read_ptr_as_rva(uint32_t at_rva) const;
    std::optional<std::string> read_cstring(uint32_t rva, size_t max_len = 512) const;

    // Resolves either an IAT slot RVA or a `jmp [rip+disp]` / `jmp [va]` import thunk RVA to an ImportEntry
    const ImportEntry* resolve_import_target(uint32_t code_or_iat_rva) const;

private:
    bool parse_loaded_bytes(const std::filesystem::path& label_path, std::string* err);
    void parse_relocations(uint32_t dir_rva, uint32_t dir_size);
    void parse_exports(uint32_t dir_rva, uint32_t dir_size);
    void parse_imports(uint32_t dir_rva, uint32_t dir_size);
    void parse_delay_imports(uint32_t dir_rva, uint32_t dir_size);
    void parse_exceptions(uint32_t dir_rva, uint32_t dir_size);
    void parse_debug_dir(uint32_t dir_rva, uint32_t dir_size);

    bool loaded_ = false;
    bool is_64bit_ = true;
    uint64_t image_base_ = 0;
    uint32_t image_size_ = 0;
    uint32_t entry_point_rva_ = 0;
    std::filesystem::path file_path_;
    std::string pdb_path_hint_;

    std::vector<uint8_t> bytes_;
    std::vector<SectionInfo> sections_;
    std::unordered_set<uint32_t> relocated_rvas_;
    std::vector<ExportEntry> exports_;
    std::unordered_map<uint32_t, std::string> exports_by_rva_;
    std::unordered_map<uint32_t, ImportEntry> imports_by_iat_rva_;
    std::unordered_map<uint32_t, uint32_t> runtime_functions_; // begin_rva -> end_rva
};

} // namespace archaeologist
