#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace archaeologist {

class PEImage;
struct AnalysisSession;

enum class BinaryRole {
    UserModePE,
    NativeUserModeNT,
    KernelDriver_WDM,
    KernelDriver_WDF,
    KernelMinifilter
};

std::string format_binary_role(BinaryRole role);

struct MitigationFinding {
    std::string name;
    std::string status;              // "Enabled (Verified)", "Metadata Only", "Disabled / Absent", "Security Finding"
    std::string metadata_claim;      // What PE header / DllCharacteristics / LoadConfig bit states
    std::string structural_evidence; // What binary tables (.reloc, GuardCF table, cookie VA, sections) show
    std::string enforcement_note;    // Runtime OS / CPU / HVCI policy distinction
    bool is_warning = false;
};

struct SectionSecurityInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_size = 0;
    std::string permissions; // e.g. "R-X", "RW-", "R--", "RWX"
    double shannon_entropy = 0.0;
    bool is_rwx = false;
    bool is_high_entropy = false;
};

struct DriverDispatchSlot {
    uint32_t irp_major_index = 0;
    std::string irp_major_name;
    uint32_t handler_rva = 0;
    uint32_t assign_insn_rva = 0;
};

struct DecodedIoctl {
    uint32_t ioctl_code = 0;
    uint32_t device_type = 0;
    uint32_t function_code = 0;
    std::string transfer_method; // METHOD_BUFFERED, METHOD_IN_DIRECT, METHOD_OUT_DIRECT, METHOD_NEITHER
    std::string required_access; // FILE_ANY_ACCESS, FILE_READ_ACCESS, FILE_WRITE_ACCESS, FILE_READ_WRITE_ACCESS
    uint32_t handler_func_rva = 0;
    uint32_t cmp_insn_rva = 0;
    std::string risk_note;
};

struct DeviceInterfaceLead {
    std::string path;            // e.g. "\Device\SampleGuard" or "\DosDevices\SampleGuard"
    std::string kind;            // "Device Object", "Symbolic Link", "SDDL ACL String"
    uint32_t string_rva = 0;
    uint32_t xref_func_rva = 0;
};

struct DriverSurfaceReport {
    BinaryRole role = BinaryRole::UserModePE;
    uint16_t pe_subsystem = 0;
    double role_confidence = 0.95;
    std::vector<std::string> classification_evidence;

    uint32_t raw_entry_rva = 0;
    uint32_t real_driver_entry_rva = 0;
    uint32_t driver_unload_rva = 0;

    bool uses_io_create_device_secure = false;
    bool uses_unsecured_io_create_device = false;
    std::string access_control_summary;

    std::vector<DriverDispatchSlot> dispatch_slots;
    std::vector<DeviceInterfaceLead> device_interfaces;
    std::vector<DecodedIoctl> ioctls;

    bool is_kernel_driver() const {
        return role == BinaryRole::KernelDriver_WDM ||
               role == BinaryRole::KernelDriver_WDF ||
               role == BinaryRole::KernelMinifilter;
    }
};

struct CapabilityFinding {
    std::string category;        // e.g. "Process & Thread Memory", "Driver & Device Surface", "Telemetry & Timing"
    std::string capability;      // Concrete capability title
    std::string status;          // "Observed" or "Inferred"
    uint32_t function_rva = 0;
    uint32_t instruction_rva = 0;
    double confidence = 0.90;
    std::string evidence;        // Supporting import / instruction / constant + RVA
};

struct AuthenticodeInfo {
    bool has_signature_blob = false;
    bool wintrust_verified = false;
    uint32_t wintrust_status_code = 0;
    std::string trust_summary = "Unsigned Binary";
    std::string signer_subject;
    std::string signer_issuer;
    std::string digest_algorithm;
};

struct SecuritySurfaceReport {
    bool evaluated = false;
    uint16_t dll_characteristics = 0;
    uint32_t pe_checksum_header = 0;
    uint32_t pe_checksum_computed = 0;
    uint64_t overlay_bytes = 0;
    bool has_embedded_authenticode = false;
    uint32_t authenticode_size = 0;
    AuthenticodeInfo authenticode;
    std::vector<uint32_t> tls_callback_rvas;

    std::vector<MitigationFinding> mitigations;
    std::vector<SectionSecurityInfo> sections;
    DriverSurfaceReport driver;
    std::vector<CapabilityFinding> capabilities;
};

class SecuritySurfaceAnalyzer {
public:
    static void analyze(const PEImage& pe, AnalysisSession& session);
    static uint32_t compute_pe_checksum(const std::vector<uint8_t>& raw_pe);
};

} // namespace archaeologist
