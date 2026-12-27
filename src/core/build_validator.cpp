#include "archaeologist/build_validator.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <sstream>

namespace archaeologist {

namespace {

constexpr DWORD kProcessTimeoutMs = 120000;

// Appends whatever is currently buffered in the pipe, without ever blocking.
void drain_pipe(HANDLE read_pipe, std::string& out_text) {
    char buf[4096];
    DWORD available = 0;
    if (!PeekNamedPipe(read_pipe, nullptr, 0, nullptr, &available, nullptr)) return;
    while (available > 0) {
        const DWORD to_read = std::min<DWORD>(available, static_cast<DWORD>(sizeof(buf)));
        DWORD bytes_read = 0;
        if (!ReadFile(read_pipe, buf, to_read, &bytes_read, nullptr) || bytes_read == 0) return;
        out_text.append(buf, bytes_read);
        available -= bytes_read;
    }
}

// Runs a command and captures stdout/stderr. If it outlives `timeout_ms`, the whole process
// tree is terminated, `out_exit_code` is WAIT_TIMEOUT and an error line is added to `out_text`.
bool run_process_capture(
    const std::wstring& cmd_line,
    const std::filesystem::path& work_dir,
    int& out_exit_code,
    std::string& out_text,
    DWORD timeout_ms = kProcessTimeoutMs) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    // Large buffer so chatty builds do not stall between polls.
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 1024 * 1024)) {
        return false;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;

    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd_line;
    const std::wstring wd = work_dir.wstring();

    const BOOL ok = CreateProcessW(
        nullptr,
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED,
        nullptr,
        wd.empty() ? nullptr : wd.c_str(),
        &si,
        &pi);

    CloseHandle(write_pipe);
    if (!ok) {
        CloseHandle(read_pipe);
        return false;
    }

    // The job lets a timeout reach grandchildren too (cmd.exe -> cmake -> ninja -> cl).
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    const bool in_job = job != nullptr && AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);

    // Poll rather than read to EOF: a hung process, or a surviving helper that inherited
    // the pipe, would otherwise block ReadFile indefinitely.
    const ULONGLONG start = GetTickCount64();
    bool timed_out = false;
    while (WaitForSingleObject(pi.hProcess, 20) == WAIT_TIMEOUT) {
        drain_pipe(read_pipe, out_text);
        if (GetTickCount64() - start >= timeout_ms) {
            timed_out = true;
            if (!in_job || !TerminateJobObject(job, WAIT_TIMEOUT)) {
                TerminateProcess(pi.hProcess, WAIT_TIMEOUT);
            }
            WaitForSingleObject(pi.hProcess, 5000);
            break;
        }
    }
    drain_pipe(read_pipe, out_text);
    CloseHandle(read_pipe);
    if (job) CloseHandle(job);

    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    if (timed_out) {
        exit_code = WAIT_TIMEOUT;
        out_text += "\nBuildValidator: error : process timed out after " +
                    std::to_string(timeout_ms / 1000) + " s and was terminated\n";
    }
    out_exit_code = static_cast<int>(exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

std::string find_on_path(const wchar_t* exe_name) {
    wchar_t out[MAX_PATH * 2]{};
    const DWORD len = SearchPathW(nullptr, exe_name, nullptr, static_cast<DWORD>(std::size(out)), out, nullptr);
    if (len > 0 && len < std::size(out)) {
        return std::filesystem::path(out).string();
    }
    return {};
}

std::string classify_diagnostic(const std::string& line) {
    if (line.find("undeclared identifier") != std::string::npos ||
        line.find("C2065") != std::string::npos ||
        line.find("C3861") != std::string::npos) {
        return "missing_declaration";
    }
    if (line.find("Cannot open include file") != std::string::npos ||
        line.find("C1083") != std::string::npos ||
        line.find("LNK2019") != std::string::npos) {
        return "unresolved_dependency";
    }
    if (line.find("cannot convert") != std::string::npos ||
        line.find("C2440") != std::string::npos ||
        line.find("C2664") != std::string::npos) {
        return "type_mismatch";
    }
    return "syntax_or_other";
}

void parse_diagnostics(const std::string& raw, std::vector<BuildDiagnostic>& out) {
    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find(": error ") != std::string::npos || line.find("error C") != std::string::npos ||
            line.find("error LNK") != std::string::npos) {
            out.push_back(BuildDiagnostic{"error", classify_diagnostic(line), line});
        } else if (line.find(": warning ") != std::string::npos || line.find("warning C") != std::string::npos) {
            out.push_back(BuildDiagnostic{"warning", classify_diagnostic(line), line});
        }
    }
}

} // namespace

ToolchainDetection BuildValidator::detect_toolchain(const std::string& compiler_hint) {
    ToolchainDetection td;
    td.cmake_path = find_on_path(L"cmake.exe");

    td.msvc_path = find_on_path(L"cl.exe");
    if (td.msvc_path.empty() && !compiler_hint.empty() && std::filesystem::exists(compiler_hint)) {
        td.msvc_path = compiler_hint;
    }
    td.has_msvc = !td.msvc_path.empty();

    // If cmake.exe or ninja.exe aren't on PATH (e.g. GUI or plain shell outside vcvarsall),
    // probe Visual Studio's bundled CMake & Ninja relative to cl.exe (`.../VC/Tools/MSVC/<ver>/bin/Hostx64/x64/cl.exe`)
    std::string ninja_path = find_on_path(L"ninja.exe");
    if ((td.cmake_path.empty() || ninja_path.empty()) && !td.msvc_path.empty()) {
        std::error_code ec;
        auto vs_root = std::filesystem::path(td.msvc_path).parent_path(); // x64
        for (int i = 0; i < 7 && vs_root.has_parent_path(); ++i) vs_root = vs_root.parent_path();
        const auto vs_cmake = vs_root / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "CMake" / "bin" / "cmake.exe";
        const auto vs_ninja = vs_root / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "Ninja" / "ninja.exe";
        if (td.cmake_path.empty() && std::filesystem::exists(vs_cmake, ec)) {
            td.cmake_path = vs_cmake.string();
        }
        if (ninja_path.empty() && std::filesystem::exists(vs_ninja, ec)) {
            ninja_path = vs_ninja.string();
        }
    }

    td.has_cmake = !td.cmake_path.empty();
    td.clang_path = find_on_path(L"clang-cl.exe");
    td.has_clang = !td.clang_path.empty();
    td.has_ninja = !ninja_path.empty();
    return td;
}

BuildValidationReport BuildValidator::validate_project(
    const std::filesystem::path& raw_project_dir,
    const std::string& compiler_hint) {
    const auto t0 = std::chrono::steady_clock::now();
    std::error_code abs_ec;
    const auto project_dir = std::filesystem::absolute(raw_project_dir, abs_ec);

    BuildValidationReport rep;
    rep.project_dir = project_dir;
    rep.toolchain = detect_toolchain(compiler_hint);

    if (!rep.toolchain.has_cmake || !std::filesystem::exists(project_dir / "CMakeLists.txt")) {
        rep.raw_output = "CMake not found or CMakeLists.txt missing in " + project_dir.string();
        return rep;
    }

    const auto build_dir = project_dir / "_build_validation";
    std::error_code ec;
    std::filesystem::remove_all(build_dir, ec);
    std::filesystem::create_directories(build_dir, ec);

    const bool have_env_cl = !find_on_path(L"cl.exe").empty() && GetEnvironmentVariableW(L"INCLUDE", nullptr, 0) > 0;
    std::filesystem::path vcvars64;
    std::filesystem::path vs_ninja;
    if (!rep.toolchain.msvc_path.empty()) {
        auto vs_root = std::filesystem::path(rep.toolchain.msvc_path).parent_path();
        for (int i = 0; i < 7 && vs_root.has_parent_path(); ++i) vs_root = vs_root.parent_path();
        const auto vc_cand = vs_root / "VC" / "Auxiliary" / "Build" / "vcvars64.bat";
        if (std::filesystem::exists(vc_cand, ec)) vcvars64 = vc_cand;
        const auto nj_cand = vs_root / "Common7" / "IDE" / "CommonExtensions" / "Microsoft" / "CMake" / "Ninja" / "ninja.exe";
        if (std::filesystem::exists(nj_cand, ec)) vs_ninja = nj_cand;
    }

    auto run_step = [&](const std::string& script_name, const std::string& cmake_args, int& exit_code, std::string& output) -> bool {
        if (have_env_cl) {
            std::wstring cmd = L"\"" + std::filesystem::path(rep.toolchain.cmake_path).wstring() + L"\" " +
                               std::filesystem::path(cmake_args).wstring();
            return run_process_capture(cmd, project_dir, exit_code, output);
        }
        const auto bat_path = build_dir / script_name;
        {
            std::ofstream bat(bat_path, std::ios::binary);
            bat << "@echo off\r\n";
            if (!vcvars64.empty()) {
                bat << "call \"" << vcvars64.string() << "\" >nul\r\n";
            }
            bat << "\"" << rep.toolchain.cmake_path << "\" " << cmake_args << "\r\n";
        }
        return run_process_capture(L"cmd.exe /c \"" + bat_path.wstring() + L"\"", project_dir, exit_code, output);
    };

    std::string cfg_args = "-S \"" + project_dir.string() + "\" -B \"" + build_dir.string() +
                           "\" -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY";
    if (rep.toolchain.has_ninja && (have_env_cl || !vcvars64.empty())) {
        cfg_args += " -G Ninja -DCMAKE_BUILD_TYPE=Release";
        if (!vs_ninja.empty()) {
            cfg_args += " -DCMAKE_MAKE_PROGRAM=\"" + vs_ninja.string() + "\"";
        }
    }

    std::string cfg_out;
    if (run_step("_cfg.cmd", cfg_args, rep.configure_exit_code, cfg_out)) {
        rep.configured_ok = (rep.configure_exit_code == 0);
    }
    rep.raw_output += "=== CMAKE CONFIGURE ===\n" + cfg_out + "\n";

    if (rep.configured_ok) {
        const std::string bld_args = "--build \"" + build_dir.string() + "\" --target reconstructed_lib --parallel";
        std::string bld_out;
        if (run_step("_bld.cmd", bld_args, rep.build_exit_code, bld_out)) {
            rep.compiled_ok = (rep.build_exit_code == 0);
        }
        rep.raw_output += "=== CMAKE BUILD (reconstructed_lib) ===\n" + bld_out + "\n";
    }

    parse_diagnostics(rep.raw_output, rep.diagnostics);

    const auto t1 = std::chrono::steady_clock::now();
    rep.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

    // Write `reports/compilation.md`
    const auto rep_path = project_dir / "reports" / "compilation.md";
    std::filesystem::create_directories(rep_path.parent_path(), ec);
    std::ofstream ofs(rep_path, std::ios::binary);
    if (ofs) {
        ofs << format_markdown_report(rep);
    }

    return rep;
}

std::string BuildValidator::format_markdown_report(const BuildValidationReport& rep) {
    std::ostringstream oss;
    oss << "# Archaeologist v4 — Build Validation Report\n\n"
        << "> **Scope Notice:** Compilation success validates C++20 syntax, header include structure, and ABI `static_assert` layout consistency. It is distinct from runtime behavioral equivalence.\n\n"
        << "| Check | Result |\n| :--- | :--- |\n"
        << "| CMake Detected | " << (rep.toolchain.has_cmake ? ("YES (`" + rep.toolchain.cmake_path + "`)") : "NO") << " |\n"
        << "| MSVC (`cl.exe`) Detected | " << (rep.toolchain.has_msvc ? ("YES (`" + rep.toolchain.msvc_path + "`)") : "NO") << " |\n"
        << "| Clang (`clang-cl.exe`) Detected | " << (rep.toolchain.has_clang ? "YES" : "NO") << " |\n"
        << "| CMake Configure | " << (rep.configured_ok ? "**PASS**" : "**FAIL**") << " (exit " << rep.configure_exit_code << ") |\n"
        << "| Compile (`reconstructed_lib`) | " << (rep.compiled_ok ? "**PASS**" : "**FAIL**") << " (exit " << rep.build_exit_code << ") |\n"
        << "| Diagnostics Captured | " << rep.diagnostics.size() << " |\n\n";

    if (!rep.diagnostics.empty()) {
        oss << "## Captured Diagnostics\n\n";
        for (const auto& d : rep.diagnostics) {
            oss << "- **[" << d.severity << " | " << d.category << "]** `" << d.message << "`\n";
        }
        oss << "\n";
    }
    return oss.str();
}

} // namespace archaeologist
