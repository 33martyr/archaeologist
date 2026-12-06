#pragma once

#include "archaeologist/model.hpp"

#include <string>
#include <vector>

namespace archaeologist {

struct DemangledTypeInfo {
    std::string full_name;
    std::string namespace_name;
    std::string short_name;
    bool is_struct = false;
    bool valid = false;
};

struct DemangledSymbolInfo {
    std::string full_declaration;
    std::string return_type;
    std::string owner_class;
    std::string function_name;
    std::vector<InferredParam> params;
    bool is_virtual = false;
    bool is_constructor = false;
    bool is_destructor = false;
    bool is_deleting_destructor = false;
    bool valid = false;
};

class Demangler {
public:
    static DemangledTypeInfo demangle_rtti_type(const std::string& rtti_type_name);
    static DemangledSymbolInfo demangle_symbol(const std::string& mangled_symbol);
    static std::string clean_type_string(std::string s);
    static void split_namespace_and_name(const std::string& full_name, std::string& out_ns, std::string& out_short);

    static bool is_operator_new_symbol(const std::string& sym);
    static bool is_sized_operator_delete_symbol(const std::string& sym);
    static bool is_any_operator_delete_symbol(const std::string& sym);
    static bool is_purecall_symbol(const std::string& sym);
};

} // namespace archaeologist
