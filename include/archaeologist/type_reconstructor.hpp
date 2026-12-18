#pragma once

#include "archaeologist/instruction_ir.hpp"
#include "archaeologist/model.hpp"

namespace archaeologist {

class TypeReconstructor {
public:
    // Enriches an IRFunction's parameter types, `this` pointer class type,
    // FieldLoad/FieldStore types, and return type using the existing RTTI/VTable/ABI AnalysisSession.
    static void refine_function_types(
        const AnalysisSession& session,
        IRFunction& fn);
};

} // namespace archaeologist
