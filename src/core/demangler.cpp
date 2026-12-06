#include "archaeologist/demangler.hpp"

#include <windows.h>
#include <dbghelp.h>

#include <algorithm>
#include <mutex>

namespace archaeologist {

namespace {

// DbgHelp functions are not guaranteed thread-safe; serialize calls with a mutex.
std::mutex g_dbghelp_mutex;

void replace_all(std::string& str, const std::string& from, const std::string& to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = str.find(from, pos)) != std::string::npos) {
        str.replace(pos, from.length(), to);
        pos += to.length();
    }
}

std::string trim_copy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
    return s.substr(b, e - b);
}

} // namespace

std::string Demangler::clean_type_string(std::string s) {
    replace_all(s, " `RTTI Type Descriptor'", "");
    replace_all(s, "`RTTI Type Descriptor'", "");
    replace_all(s, "class ", "");
    replace_all(s, "struct ", "");
    replace_all(s, "union ", "");
    replace_all(s, "enum ", "");
    replace_all(s, "__int64", "int64_t");
    replace_all(s, "unsigned int64_t", "uint64_t");
    replace_all(s, "__ptr64", "");
    replace_all(s, " *", "*");
    replace_all(s, " &", "&");
    while (s.find("  ") != std::string::npos) {
        replace_all(s, "  ", " ");
    }
    return trim_copy(s);
}

void Demangler::split_namespace_and_name(const std::string& full_name, std::string& out_ns, std::string& out_short) {
    int angle_depth = 0;
    size_t last_sep = std::string::npos;
    for (size_t i = 0; i + 1 < full_name.size(); ++i) {
        const char c = full_name[i];
        if (c == '<') ++angle_depth;
        else if (c == '>' && angle_depth > 0) --angle_depth;
        else if (angle_depth == 0 && c == ':' && full_name[i + 1] == ':') {
            last_sep = i;
            ++i;
        }
    }
    if (last_sep == std::string::npos) {
        out_ns.clear();
        out_short = full_name;
    } else {
        out_ns = full_name.substr(0, last_sep);
        out_short = full_name.substr(last_sep + 2);
    }
}

DemangledTypeInfo Demangler::demangle_rtti_type(const std::string& rtti_type_name) {
    DemangledTypeInfo info;
    if (rtti_type_name.size() < 5 || rtti_type_name[0] != '.' || rtti_type_name[1] != '?') {
        return info;
    }
    info.is_struct = rtti_type_name.starts_with(".?AU");

    const std::string wrapped = "??_R0" + rtti_type_name.substr(1) + "@8";
    char buf[2048]{};
    DWORD len = 0;
    {
        std::lock_guard<std::mutex> lock(g_dbghelp_mutex);
        len = UnDecorateSymbolName(wrapped.c_str(), buf, static_cast<DWORD>(sizeof(buf)), UNDNAME_COMPLETE);
    }

    std::string decoded;
    if (len > 0 && std::string_view(buf) != wrapped) {
        decoded = clean_type_string(buf);
    } else {
        // Fallback manual decode for simple .?AVCPlayer@Engine@@ names
        std::string body = rtti_type_name.substr(4); // skip .?AV or .?AU
        if (body.ends_with("@@")) body.resize(body.size() - 2);
        std::vector<std::string> parts;
        size_t start = 0;
        while (start < body.size()) {
            size_t at = body.find('@', start);
            if (at == std::string::npos) {
                parts.push_back(body.substr(start));
                break;
            }
            if (at > start) parts.push_back(body.substr(start, at - start));
            start = at + 1;
        }
        std::reverse(parts.begin(), parts.end());
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) decoded += "::";
            decoded += parts[i];
        }
    }

    if (!decoded.empty()) {
        info.full_name = decoded;
        split_namespace_and_name(decoded, info.namespace_name, info.short_name);
        info.valid = true;
    }
    return info;
}

DemangledSymbolInfo Demangler::demangle_symbol(const std::string& mangled_symbol) {
    DemangledSymbolInfo out;
    if (mangled_symbol.empty() || mangled_symbol[0] != '?') {
        return out;
    }

    char full_buf[4096]{};
    char name_only_buf[2048]{};
    DWORD full_len = 0;
    DWORD name_len = 0;
    {
        std::lock_guard<std::mutex> lock(g_dbghelp_mutex);
        full_len = UnDecorateSymbolName(
            mangled_symbol.c_str(), full_buf, static_cast<DWORD>(sizeof(full_buf)),
            UNDNAME_NO_MS_KEYWORDS | UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_ALLOCATION_MODEL);
        name_len = UnDecorateSymbolName(
            mangled_symbol.c_str(), name_only_buf, static_cast<DWORD>(sizeof(name_only_buf)),
            UNDNAME_NAME_ONLY);
    }

    if (full_len == 0 || std::string_view(full_buf) == mangled_symbol) {
        return out;
    }

    out.valid = true;
    out.full_declaration = clean_type_string(full_buf);
    std::string qual_name = name_len > 0 ? clean_type_string(name_only_buf) : "";

    if (mangled_symbol.starts_with("??0")) out.is_constructor = true;
    if (mangled_symbol.starts_with("??1")) out.is_destructor = true;
    if (mangled_symbol.starts_with("??_G") || mangled_symbol.starts_with("??_E")) {
        out.is_destructor = true;
        out.is_deleting_destructor = true;
    }
    if (out.full_declaration.find("virtual ") != std::string::npos) {
        out.is_virtual = true;
    }

    if (!qual_name.empty()) {
        std::string owner, fn;
        split_namespace_and_name(qual_name, owner, fn);
        out.owner_class = owner;
        out.function_name = fn;
    }

    // Extract return type and parameter list from full_declaration
    std::string decl = out.full_declaration;
    replace_all(decl, "virtual ", "");
    replace_all(decl, "static ", "");

    int paren_depth = 0;
    size_t open_paren = std::string::npos;
    size_t close_paren = std::string::npos;
    for (size_t i = decl.size(); i > 0; --i) {
        const char c = decl[i - 1];
        if (c == ')') {
            if (paren_depth == 0) close_paren = i - 1;
            ++paren_depth;
        } else if (c == '(') {
            --paren_depth;
            if (paren_depth == 0) {
                open_paren = i - 1;
                break;
            }
        }
    }

    if (open_paren != std::string::npos && close_paren != std::string::npos && close_paren > open_paren) {
        const std::string before_paren = trim_copy(decl.substr(0, open_paren));
        if (!qual_name.empty()) {
            const size_t qpos = before_paren.rfind(qual_name);
            if (qpos != std::string::npos && qpos > 0) {
                out.return_type = trim_copy(before_paren.substr(0, qpos));
            }
        }
        if (out.return_type.empty() && !out.is_constructor && !out.is_destructor) {
            out.return_type = "void";
        }

        const std::string param_str = trim_copy(decl.substr(open_paren + 1, close_paren - open_paren - 1));
        if (!param_str.empty() && param_str != "void") {
            int angle = 0;
            int paren = 0;
            size_t start = 0;
            int idx = 1;
            for (size_t i = 0; i <= param_str.size(); ++i) {
                const bool at_end = (i == param_str.size());
                const char c = at_end ? ',' : param_str[i];
                if (!at_end) {
                    if (c == '<') ++angle;
                    else if (c == '>' && angle > 0) --angle;
                    else if (c == '(') ++paren;
                    else if (c == ')' && paren > 0) --paren;
                }
                if (at_end || (c == ',' && angle == 0 && paren == 0)) {
                    std::string pt = trim_copy(param_str.substr(start, i - start));
                    if (!pt.empty() && pt != "void") {
                        out.params.push_back(InferredParam{pt, "arg" + std::to_string(idx++)});
                    }
                    start = i + 1;
                }
            }
        }
    }

    return out;
}

bool Demangler::is_operator_new_symbol(const std::string& sym) {
    // ??2@YAPEAX_K@Z (x64 operator new), ??2@YAPAXI@Z (x86 operator new)
    return sym.starts_with("??2@") || sym.find("operator new") != std::string::npos;
}

bool Demangler::is_sized_operator_delete_symbol(const std::string& sym) {
    // ??3@YAXPEAX_K@Z (x64 operator delete(void*, size_t)), ??3@YAXPAXI@Z (x86)
    return sym.starts_with("??3@YAXPEAX_K") || sym.starts_with("??3@YAXPAXI") ||
           sym == "??3@YAXPEAX_K@Z" || sym == "??3@YAXPAXI@Z";
}

bool Demangler::is_any_operator_delete_symbol(const std::string& sym) {
    return sym.starts_with("??3@") || sym.find("operator delete") != std::string::npos;
}

bool Demangler::is_purecall_symbol(const std::string& sym) {
    return sym == "_purecall" || sym == "__purecall" || sym == "__cxa_pure_virtual";
}

} // namespace archaeologist
