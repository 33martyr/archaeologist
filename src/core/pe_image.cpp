#include "archaeologist/pe_image.hpp"

#include <windows.h>

#include <cstring>
#include <fstream>

namespace archaeologist {

bool SectionInfo::is_executable() const {
    return (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 ||
           (characteristics & IMAGE_SCN_CNT_CODE) != 0;
}

bool SectionInfo::is_readable() const {
    return (characteristics & IMAGE_SCN_MEM_READ) != 0;
}

bool SectionInfo::is_writable() const {
    return (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
}

bool PEImage::load(const std::filesystem::path& path, std::string* err) {
    loaded_ = false;
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        if (err) *err = "Unable to open binary file: " + path.string();
        return false;
    }
    const auto file_size = ifs.tellg();
    if (file_size < static_cast<std::streamoff>(sizeof(IMAGE_DOS_HEADER))) {
        if (err) *err = "File too small to be a valid PE image.";
        return false;
    }

    bytes_.resize(static_cast<size_t>(file_size));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char*>(bytes_.data()), file_size)) {
        if (err) *err = "Failed reading binary bytes.";
        return false;
    }

    return parse_loaded_bytes(path, err);
}

bool PEImage::load_from_memory(std::vector<uint8_t> bytes, const std::string& virtual_name, std::string* err) {
    loaded_ = false;
    bytes_ = std::move(bytes);
    return parse_loaded_bytes(std::filesystem::path(virtual_name), err);
}

bool PEImage::parse_loaded_bytes(const std::filesystem::path& label_path, std::string* err) {
    loaded_ = false;
    sections_.clear();
    relocated_rvas_.clear();
    exports_.clear();
    exports_by_rva_.clear();
    imports_by_iat_rva_.clear();
    runtime_functions_.clear();
    pdb_path_hint_.clear();

    if (bytes_.size() < sizeof(IMAGE_DOS_HEADER)) {
        if (err) *err = "Buffer too small to be a valid PE image.";
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes_.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER) > bytes_.size()) {
        if (err) *err = "Invalid DOS header or e_lfanew offset.";
        return false;
    }

    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    uint32_t pe_sig = 0;
    std::memcpy(&pe_sig, bytes_.data() + nt_off, sizeof(pe_sig));
    if (pe_sig != IMAGE_NT_SIGNATURE) {
        if (err) *err = "Invalid PE NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_hdr{};
    std::memcpy(&file_hdr, bytes_.data() + nt_off + sizeof(uint32_t), sizeof(file_hdr));

    const size_t opt_off = nt_off + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);
    if (opt_off + sizeof(uint16_t) > bytes_.size() || opt_off + file_hdr.SizeOfOptionalHeader > bytes_.size()) {
        if (err) *err = "Truncated PE Optional Header.";
        return false;
    }

    uint16_t opt_magic = 0;
    std::memcpy(&opt_magic, bytes_.data() + opt_off, sizeof(opt_magic));

    IMAGE_DATA_DIRECTORY data_dirs[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};
    uint32_t num_rva_and_sizes = 0;

    if (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (file_hdr.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
            if (err) *err = "Invalid PE32+ optional header size.";
            return false;
        }
        IMAGE_OPTIONAL_HEADER64 opt64{};
        std::memcpy(&opt64, bytes_.data() + opt_off, sizeof(opt64));
        is_64bit_ = true;
        image_base_ = opt64.ImageBase;
        image_size_ = opt64.SizeOfImage;
        entry_point_rva_ = opt64.AddressOfEntryPoint;
        num_rva_and_sizes = (opt64.NumberOfRvaAndSizes < IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
                                ? opt64.NumberOfRvaAndSizes
                                : IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        for (uint32_t i = 0; i < num_rva_and_sizes; ++i) {
            data_dirs[i] = opt64.DataDirectory[i];
        }
    } else if (opt_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (file_hdr.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
            if (err) *err = "Invalid PE32 optional header size.";
            return false;
        }
        IMAGE_OPTIONAL_HEADER32 opt32{};
        std::memcpy(&opt32, bytes_.data() + opt_off, sizeof(opt32));
        is_64bit_ = false;
        image_base_ = opt32.ImageBase;
        image_size_ = opt32.SizeOfImage;
        entry_point_rva_ = opt32.AddressOfEntryPoint;
        num_rva_and_sizes = (opt32.NumberOfRvaAndSizes < IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
                                ? opt32.NumberOfRvaAndSizes
                                : IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        for (uint32_t i = 0; i < num_rva_and_sizes; ++i) {
            data_dirs[i] = opt32.DataDirectory[i];
        }
    } else {
        if (err) *err = "Unsupported PE Optional Header magic (expected PE32 or PE32+).";
        return false;
    }

    const size_t sec_table_off = opt_off + file_hdr.SizeOfOptionalHeader;
    if (sec_table_off + static_cast<size_t>(file_hdr.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) > bytes_.size()) {
        if (err) *err = "Truncated PE Section Table.";
        return false;
    }

    sections_.reserve(file_hdr.NumberOfSections);
    for (uint16_t i = 0; i < file_hdr.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        std::memcpy(&sh, bytes_.data() + sec_table_off + static_cast<size_t>(i) * sizeof(sh), sizeof(sh));
        char sec_name[9]{};
        std::memcpy(sec_name, sh.Name, 8);

        SectionInfo si;
        si.name = sec_name;
        si.virtual_address = sh.VirtualAddress;
        si.virtual_size = sh.Misc.VirtualSize != 0 ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        si.raw_offset = sh.PointerToRawData;
        si.raw_size = sh.SizeOfRawData;
        si.characteristics = sh.Characteristics;
        sections_.push_back(std::move(si));
    }

    file_path_ = label_path;
    loaded_ = true;

    if (data_dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0) {
        parse_relocations(data_dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress,
                          data_dirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
    }
    if (data_dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress != 0) {
        parse_exports(data_dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress,
                      data_dirs[IMAGE_DIRECTORY_ENTRY_EXPORT].Size);
    }
    if (data_dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        parse_imports(data_dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress,
                      data_dirs[IMAGE_DIRECTORY_ENTRY_IMPORT].Size);
    }
    if (data_dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0) {
        parse_delay_imports(data_dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress,
                            data_dirs[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size);
    }
    if (is_64bit_ && data_dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0) {
        parse_exceptions(data_dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress,
                         data_dirs[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size);
    }
    if (data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress != 0) {
        parse_debug_dir(data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress,
                        data_dirs[IMAGE_DIRECTORY_ENTRY_DEBUG].Size);
    }

    return true;
}

const SectionInfo* PEImage::section_for_rva(uint32_t rva) const {
    for (const auto& s : sections_) {
        const uint32_t span = s.virtual_size > s.raw_size ? s.virtual_size : s.raw_size;
        if (rva >= s.virtual_address && rva < s.virtual_address + span) {
            return &s;
        }
    }
    return nullptr;
}

bool PEImage::is_valid_rva(uint32_t rva, size_t len) const {
    if (!loaded_ || rva == 0 || rva >= image_size_) return false;
    return ptr_at_rva(rva, len) != nullptr;
}

bool PEImage::is_code_rva(uint32_t rva) const {
    const auto* sec = section_for_rva(rva);
    return sec != nullptr && sec->is_executable();
}

bool PEImage::is_rdata_or_data_rva(uint32_t rva) const {
    const auto* sec = section_for_rva(rva);
    return sec != nullptr && sec->is_readable() && !sec->is_executable();
}

std::optional<size_t> PEImage::rva_to_file_offset(uint32_t rva) const {
    for (const auto& s : sections_) {
        if (rva >= s.virtual_address && rva < s.virtual_address + s.raw_size) {
            const size_t off = static_cast<size_t>(s.raw_offset) + (rva - s.virtual_address);
            if (off < bytes_.size()) {
                return off;
            }
        }
    }
    // Header RVA fallback
    if (!sections_.empty() && rva < sections_.front().virtual_address && rva < bytes_.size()) {
        return static_cast<size_t>(rva);
    }
    return std::nullopt;
}

std::optional<uint32_t> PEImage::va_to_rva(uint64_t va) const {
    if (va < image_base_) return std::nullopt;
    const uint64_t diff = va - image_base_;
    if (diff == 0 || diff >= image_size_) return std::nullopt;
    return static_cast<uint32_t>(diff);
}

const uint8_t* PEImage::ptr_at_rva(uint32_t rva, size_t min_bytes) const {
    auto off = rva_to_file_offset(rva);
    if (!off.has_value()) return nullptr;
    if (min_bytes > bytes_.size() - *off) return nullptr; // *off < size(); the sum could wrap on x86
    return bytes_.data() + *off;
}

std::optional<uint8_t> PEImage::read_u8(uint32_t rva) const {
    const uint8_t* p = ptr_at_rva(rva, 1);
    if (!p) return std::nullopt;
    return *p;
}

std::optional<uint16_t> PEImage::read_u16(uint32_t rva) const {
    const uint8_t* p = ptr_at_rva(rva, 2);
    if (!p) return std::nullopt;
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::optional<uint32_t> PEImage::read_u32(uint32_t rva) const {
    const uint8_t* p = ptr_at_rva(rva, 4);
    if (!p) return std::nullopt;
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::optional<int32_t> PEImage::read_i32(uint32_t rva) const {
    const uint8_t* p = ptr_at_rva(rva, 4);
    if (!p) return std::nullopt;
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::optional<uint64_t> PEImage::read_u64(uint32_t rva) const {
    const uint8_t* p = ptr_at_rva(rva, 8);
    if (!p) return std::nullopt;
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::optional<uint32_t> PEImage::read_ptr_as_rva(uint32_t at_rva) const {
    if (is_64bit_) {
        auto v = read_u64(at_rva);
        if (!v) return std::nullopt;
        return va_to_rva(*v);
    } else {
        auto v = read_u32(at_rva);
        if (!v) return std::nullopt;
        return va_to_rva(static_cast<uint64_t>(*v));
    }
}

std::optional<std::string> PEImage::read_cstring(uint32_t rva, size_t max_len) const {
    auto off = rva_to_file_offset(rva);
    if (!off) return std::nullopt;
    std::string out;
    const size_t limit = std::min(bytes_.size() - *off, max_len);
    for (size_t i = 0; i < limit; ++i) {
        const char ch = static_cast<char>(bytes_[*off + i]);
        if (ch == '\0') {
            return out;
        }
        if (static_cast<unsigned char>(ch) < 0x20 && ch != '\t') {
            return std::nullopt;
        }
        out.push_back(ch);
    }
    return std::nullopt; // Unterminated within max_len
}

const ImportEntry* PEImage::resolve_import_target(uint32_t code_or_iat_rva) const {
    auto direct = imports_by_iat_rva_.find(code_or_iat_rva);
    if (direct != imports_by_iat_rva_.end()) {
        return &direct->second;
    }
    // Check for indirect JMP import thunk: FF 25 <disp32> (or REX + FF 25 <disp32>)
    const uint8_t* p = ptr_at_rva(code_or_iat_rva, 6);
    if (!p) return nullptr;
    uint32_t thunk_rva = code_or_iat_rva;
    if ((p[0] & 0xF0) == 0x40 && ptr_at_rva(code_or_iat_rva, 7)) {
        p += 1;
        thunk_rva += 1;
    }
    if (p[0] == 0xFF && p[1] == 0x25) {
        int32_t disp = 0;
        std::memcpy(&disp, p + 2, sizeof(disp));
        uint32_t iat_rva = 0;
        if (is_64bit_) {
            iat_rva = static_cast<uint32_t>(static_cast<int64_t>(thunk_rva + 6) + disp);
        } else {
            auto rva_opt = va_to_rva(static_cast<uint32_t>(disp));
            if (rva_opt) iat_rva = *rva_opt;
        }
        auto it = imports_by_iat_rva_.find(iat_rva);
        if (it != imports_by_iat_rva_.end()) {
            return &it->second;
        }
    }
    return nullptr;
}

void PEImage::parse_relocations(uint32_t dir_rva, uint32_t dir_size) {
    uint32_t cur = dir_rva;
    const uint32_t end = dir_rva + dir_size;
    while (cur + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        auto page_rva = read_u32(cur);
        auto block_size = read_u32(cur + 4);
        if (!page_rva || !block_size || *block_size < sizeof(IMAGE_BASE_RELOCATION)) break;
        // Compare against the remaining bytes: `cur + *block_size` can wrap in 32 bits and move `cur` backwards forever.
        if (*block_size > end - cur) break;

        const uint32_t entry_count = (*block_size - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        for (uint32_t i = 0; i < entry_count; ++i) {
            auto entry = read_u16(cur + sizeof(IMAGE_BASE_RELOCATION) + i * sizeof(uint16_t));
            if (!entry) break;
            const uint16_t type = (*entry >> 12) & 0xF;
            const uint16_t offset = *entry & 0x0FFF;
            if (type == IMAGE_REL_BASED_DIR64 || type == IMAGE_REL_BASED_HIGHLOW) {
                relocated_rvas_.insert(*page_rva + offset);
            }
        }
        cur += *block_size;
    }
}

void PEImage::parse_exports(uint32_t dir_rva, uint32_t dir_size) {
    const uint8_t* p = ptr_at_rva(dir_rva, sizeof(IMAGE_EXPORT_DIRECTORY));
    if (!p) return;
    IMAGE_EXPORT_DIRECTORY exp{};
    std::memcpy(&exp, p, sizeof(exp));

    if (exp.NumberOfFunctions == 0 || exp.NumberOfFunctions > 262144) return;

    std::unordered_map<uint16_t, std::string> ord_to_name;
    for (uint32_t i = 0; i < exp.NumberOfNames && i < 262144; ++i) {
        auto name_rva = read_u32(exp.AddressOfNames + i * 4);
        auto ord_idx = read_u16(exp.AddressOfNameOrdinals + i * 2);
        if (!name_rva || !ord_idx) continue;
        auto name_str = read_cstring(*name_rva, 1024);
        if (name_str) {
            ord_to_name[*ord_idx] = *name_str;
        }
    }

    for (uint32_t i = 0; i < exp.NumberOfFunctions; ++i) {
        auto fn_rva = read_u32(exp.AddressOfFunctions + i * 4);
        if (!fn_rva || *fn_rva == 0) continue;
        // Skip forwarded exports pointing inside the export directory
        if (*fn_rva >= dir_rva && *fn_rva < dir_rva + dir_size) continue;

        ExportEntry ee;
        ee.rva = *fn_rva;
        ee.ordinal = exp.Base + i;
        auto it = ord_to_name.find(static_cast<uint16_t>(i));
        if (it != ord_to_name.end()) {
            ee.name = it->second;
            exports_by_rva_.emplace(*fn_rva, ee.name);
        }
        exports_.push_back(std::move(ee));
    }
}

void PEImage::parse_imports(uint32_t dir_rva, uint32_t dir_size) {
    uint32_t cur = dir_rva;
    const uint32_t max_end = dir_rva + dir_size;
    for (uint32_t mod_idx = 0; mod_idx < 4096 && cur + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= max_end; ++mod_idx, cur += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const uint8_t* p = ptr_at_rva(cur, sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (!p) break;
        IMAGE_IMPORT_DESCRIPTOR desc{};
        std::memcpy(&desc, p, sizeof(desc));
        if (desc.Name == 0 && desc.FirstThunk == 0) break;

        std::string dll_name = read_cstring(desc.Name, 260).value_or("unknown.dll");
        uint32_t ilt_rva = desc.OriginalFirstThunk != 0 ? desc.OriginalFirstThunk : desc.FirstThunk;
        uint32_t iat_rva = desc.FirstThunk;
        const uint32_t step = pointer_size();

        for (uint32_t slot = 0; slot < 65536; ++slot) {
            const uint32_t cur_ilt = ilt_rva + slot * step;
            const uint32_t cur_iat = iat_rva + slot * step;

            ImportEntry ie;
            ie.iat_rva = cur_iat;
            ie.module_name = dll_name;

            if (is_64bit_) {
                auto thunk = read_u64(cur_ilt);
                if (!thunk || *thunk == 0) break;
                if ((*thunk & IMAGE_ORDINAL_FLAG64) != 0) {
                    ie.by_ordinal = true;
                    ie.ordinal = static_cast<uint16_t>(*thunk & 0xFFFFu);
                } else {
                    const uint32_t hint_name_rva = static_cast<uint32_t>(*thunk & 0x7FFFFFFFull);
                    ie.ordinal = read_u16(hint_name_rva).value_or(0);
                    ie.function_name = read_cstring(hint_name_rva + 2, 1024).value_or("");
                }
            } else {
                auto thunk = read_u32(cur_ilt);
                if (!thunk || *thunk == 0) break;
                if ((*thunk & IMAGE_ORDINAL_FLAG32) != 0) {
                    ie.by_ordinal = true;
                    ie.ordinal = static_cast<uint16_t>(*thunk & 0xFFFFu);
                } else {
                    const uint32_t hint_name_rva = *thunk & 0x7FFFFFFFu;
                    ie.ordinal = read_u16(hint_name_rva).value_or(0);
                    ie.function_name = read_cstring(hint_name_rva + 2, 1024).value_or("");
                }
            }
            imports_by_iat_rva_[cur_iat] = std::move(ie);
        }
    }
}

void PEImage::parse_delay_imports(uint32_t dir_rva, uint32_t dir_size) {
    if (dir_size < sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) || dir_rva > UINT32_MAX - dir_size) return;
    uint32_t cur = dir_rva;
    const uint32_t max_end = dir_rva + dir_size;

    for (uint32_t mod_idx = 0; mod_idx < 1024 && cur + sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) <= max_end;
         ++mod_idx, cur += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
        const uint8_t* p = ptr_at_rva(cur, sizeof(IMAGE_DELAYLOAD_DESCRIPTOR));
        if (!p) break;
        IMAGE_DELAYLOAD_DESCRIPTOR desc{};
        std::memcpy(&desc, p, sizeof(desc));
        if (desc.DllNameRVA == 0 && desc.ImportAddressTableRVA == 0) break;

        const bool rva_based = (desc.Attributes.AllAttributes & 1u) != 0;
        auto to_rva = [&](uint32_t field) -> uint32_t {
            if (rva_based) return field;
            return va_to_rva(static_cast<uint64_t>(field)).value_or(0);
        };

        const uint32_t name_rva = to_rva(desc.DllNameRVA);
        const uint32_t iat_rva = to_rva(desc.ImportAddressTableRVA);
        const uint32_t int_rva = to_rva(desc.ImportNameTableRVA);
        if (iat_rva == 0 || int_rva == 0) continue;

        std::string dll_name = read_cstring(name_rva, 260).value_or("unknown_delay.dll");
        const uint32_t step = pointer_size();

        for (uint32_t slot = 0; slot < 8192; ++slot) {
            const uint32_t cur_int = int_rva + slot * step;
            const uint32_t cur_iat = iat_rva + slot * step;

            ImportEntry ie;
            ie.iat_rva = cur_iat;
            ie.module_name = dll_name;
            ie.is_delayed = true;

            if (is_64bit_) {
                auto thunk = read_u64(cur_int);
                if (!thunk || *thunk == 0) break;
                if ((*thunk & IMAGE_ORDINAL_FLAG64) != 0) {
                    ie.by_ordinal = true;
                    ie.ordinal = static_cast<uint16_t>(*thunk & 0xFFFFu);
                } else {
                    const uint32_t hint_rva = rva_based
                                                  ? static_cast<uint32_t>(*thunk & 0x7FFFFFFFull)
                                                  : va_to_rva(*thunk).value_or(0);
                    if (hint_rva == 0) break;
                    ie.ordinal = read_u16(hint_rva).value_or(0);
                    ie.function_name = read_cstring(hint_rva + 2, 1024).value_or("");
                }
            } else {
                auto thunk = read_u32(cur_int);
                if (!thunk || *thunk == 0) break;
                if ((*thunk & IMAGE_ORDINAL_FLAG32) != 0) {
                    ie.by_ordinal = true;
                    ie.ordinal = static_cast<uint16_t>(*thunk & 0xFFFFu);
                } else {
                    const uint32_t hint_rva = rva_based
                                                  ? (*thunk & 0x7FFFFFFFu)
                                                  : va_to_rva(static_cast<uint64_t>(*thunk)).value_or(0);
                    if (hint_rva == 0) break;
                    ie.ordinal = read_u16(hint_rva).value_or(0);
                    ie.function_name = read_cstring(hint_rva + 2, 1024).value_or("");
                }
            }
            imports_by_iat_rva_[cur_iat] = std::move(ie);
        }
    }
}

void PEImage::parse_exceptions(uint32_t dir_rva, uint32_t dir_size) {
    const uint32_t count = dir_size / 12u; // sizeof(RUNTIME_FUNCTION) == 12 on x64
    struct RawRF {
        uint32_t begin = 0;
        uint32_t end = 0;
        uint32_t unwind = 0;
    };
    std::vector<RawRF> rfs;
    rfs.reserve(std::min<uint32_t>(count, 500000));
    for (uint32_t i = 0; i < count && i < 500000; ++i) {
        const uint32_t entry_rva = dir_rva + i * 12u;
        auto begin_rva = read_u32(entry_rva);
        auto end_rva = read_u32(entry_rva + 4);
        auto unwind_rva = read_u32(entry_rva + 8);
        if (!begin_rva || !end_rva || *begin_rva == 0 || *end_rva <= *begin_rva) continue;
        rfs.push_back(RawRF{*begin_rva, *end_rva, unwind_rva.value_or(0)});
    }

    // Resolve x64 UNW_FLAG_CHAININFO (0x4) chained unwind chunks back to their root function
    auto resolve_chain_root = [&](uint32_t unwind_rva) -> std::optional<uint32_t> {
        uint32_t cur_unwind = unwind_rva;
        std::optional<uint32_t> root_begin;
        for (int hops = 0; hops < 8 && cur_unwind != 0; ++hops) {
            auto b0 = read_u8(cur_unwind);
            auto num_codes = read_u8(cur_unwind + 2);
            if (!b0 || !num_codes) break;
            const uint8_t flags = (*b0 >> 3) & 0x1Fu;
            if ((flags & 0x04u) == 0) break; // Not UNW_FLAG_CHAININFO
            const uint32_t aligned_codes = (static_cast<uint32_t>(*num_codes) + 1u) & ~1u;
            const uint32_t chain_off = cur_unwind + 4u + aligned_codes * 2u;
            auto p_begin = read_u32(chain_off);
            auto p_unwind = read_u32(chain_off + 8u);
            if (!p_begin || *p_begin == 0) break;
            root_begin = *p_begin;
            cur_unwind = p_unwind.value_or(0);
        }
        return root_begin;
    };

    // First register all non-chained primary functions
    for (const auto& rf : rfs) {
        if (!resolve_chain_root(rf.unwind).has_value()) {
            auto& slot = runtime_functions_[rf.begin];
            if (rf.end > slot) slot = rf.end;
        }
    }
    // Then merge chained unwind chunks into their root function's span
    for (const auto& rf : rfs) {
        if (auto root = resolve_chain_root(rf.unwind)) {
            auto& slot = runtime_functions_[*root];
            if (rf.end > slot) slot = rf.end;
        }
    }
}

void PEImage::parse_debug_dir(uint32_t dir_rva, uint32_t dir_size) {
    const uint32_t count = dir_size / sizeof(IMAGE_DEBUG_DIRECTORY);
    for (uint32_t i = 0; i < count && i < 32; ++i) {
        const uint8_t* p = ptr_at_rva(dir_rva + i * sizeof(IMAGE_DEBUG_DIRECTORY), sizeof(IMAGE_DEBUG_DIRECTORY));
        if (!p) break;
        IMAGE_DEBUG_DIRECTORY dbg{};
        std::memcpy(&dbg, p, sizeof(dbg));
        if (dbg.Type == IMAGE_DEBUG_TYPE_CODEVIEW && dbg.SizeOfData >= 24) {
            const uint8_t* cv = nullptr;
            if (dbg.AddressOfRawData != 0) {
                cv = ptr_at_rva(dbg.AddressOfRawData, dbg.SizeOfData);
            } else if (dbg.PointerToRawData != 0 && dbg.PointerToRawData < bytes_.size() &&
                       dbg.SizeOfData <= bytes_.size() - dbg.PointerToRawData) {
                cv = bytes_.data() + dbg.PointerToRawData;
            }
            if (cv && std::memcmp(cv, "RSDS", 4) == 0) {
                const char* path_ptr = reinterpret_cast<const char*>(cv + 24);
                const size_t max_chars = dbg.SizeOfData - 24;
                size_t len = 0;
                while (len < max_chars && path_ptr[len] != '\0') ++len;
                pdb_path_hint_.assign(path_ptr, len);
            }
        }
    }
}

} // namespace archaeologist
