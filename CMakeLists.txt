cmake_minimum_required(VERSION 3.24)
project(ABIArchaeologist VERSION 4.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Place all built binaries in build/bin for seamless DLL & sample resolution
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
foreach(OUTPUTCONFIG DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    string(TOUPPER ${OUTPUTCONFIG} OUTPUTCONFIG_UPPER)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER} "${CMAKE_BINARY_DIR}/bin")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER} "${CMAKE_BINARY_DIR}/lib")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${OUTPUTCONFIG_UPPER} "${CMAKE_BINARY_DIR}/lib")
endforeach()

if(MSVC)
    add_compile_options(/utf-8 /EHsc /MP /W4 /wd4100 /wd4201 /wd4458)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE)
endif()

include(FetchContent)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON)
set(CMAKE_WARN_DEPRECATED OFF CACHE BOOL "" FORCE)

# 1. nlohmann/json (lightweight release archive)
FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(nlohmann_json)

# 2. Zydis x86/x64 disassembler
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ZYAN_FORCE_STATIC_CRT OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG        v4.1.1
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(zydis)

# 3. Dear ImGui (docking branch) for standalone GUI
FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG        v1.93.1-docking
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(imgui)

add_library(imgui_dx11 STATIC
    "${imgui_SOURCE_DIR}/imgui.cpp"
    "${imgui_SOURCE_DIR}/imgui_draw.cpp"
    "${imgui_SOURCE_DIR}/imgui_tables.cpp"
    "${imgui_SOURCE_DIR}/imgui_widgets.cpp"
    "${imgui_SOURCE_DIR}/imgui_demo.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp"
    "${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp"
    "${imgui_SOURCE_DIR}/misc/cpp/imgui_stdlib.cpp"
)
target_include_directories(imgui_dx11 PUBLIC
    "${imgui_SOURCE_DIR}"
    "${imgui_SOURCE_DIR}/backends"
    "${imgui_SOURCE_DIR}/misc/cpp"
)
target_link_libraries(imgui_dx11 PUBLIC d3d11 dxgi d3dcompiler dwmapi)

# 4. Locate Microsoft DIA SDK for native PDB enrichment & validation
set(ARCHAEOLOGIST_HAS_DIA 0)
set(DIA_SDK_CANDIDATES "")
if(DEFINED ENV{VSINSTALLDIR})
    list(APPEND DIA_SDK_CANDIDATES "$ENV{VSINSTALLDIR}/DIA SDK")
endif()
# Infer VS root from MSVC cl.exe path (.../VC/Tools/MSVC/<ver>/bin/Hostx64/x64/cl.exe)
get_filename_component(_CL_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
get_filename_component(_VS_GUESS "${_CL_DIR}/../../../../../../.." ABSOLUTE)
list(APPEND DIA_SDK_CANDIDATES "${_VS_GUESS}/DIA SDK")
list(APPEND DIA_SDK_CANDIDATES
    "C:/Program Files/Microsoft Visual Studio/18/Professional/DIA SDK"
    "C:/Program Files/Microsoft Visual Studio/18/Community/DIA SDK"
    "C:/Program Files/Microsoft Visual Studio/18/Enterprise/DIA SDK"
    "C:/Program Files/Microsoft Visual Studio/2022/Professional/DIA SDK"
    "C:/Program Files/Microsoft Visual Studio/2022/Community/DIA SDK"
    "C:/Program Files/Microsoft Visual Studio/2022/Enterprise/DIA SDK"
)

foreach(_CAND IN LISTS DIA_SDK_CANDIDATES)
    if(EXISTS "${_CAND}/include/dia2.h" AND EXISTS "${_CAND}/lib/amd64/diaguids.lib")
        set(DIA_SDK_DIR "${_CAND}")
        set(ARCHAEOLOGIST_HAS_DIA 1)
        break()
    endif()
endforeach()

if(ARCHAEOLOGIST_HAS_DIA)
    message(STATUS "ABI Archaeologist: Found Microsoft DIA SDK at ${DIA_SDK_DIR}")
else()
    message(WARNING "ABI Archaeologist: DIA SDK not found; building without native PDB reader.")
endif()

# 5. Core Reconstruction Engine Library
add_library(archaeologist_core STATIC
    src/core/model.cpp
    src/core/pe_image.cpp
    src/core/demangler.cpp
    src/core/rtti_analyzer.cpp
    src/core/disasm_analyzer.cpp
    src/core/intelligence_analyzer.cpp
    src/core/pdb_enricher.cpp
    src/core/ida_importer.cpp
    src/core/project_exporter.cpp
    src/core/benchmark_engine.cpp
    src/core/cfg_analyzer.cpp
    src/core/security_surface.cpp
    src/core/binary_evolution_differ.cpp
    src/core/ecosystem_analyzer.cpp
    src/core/patch_lab.cpp
    src/core/instruction_ir.cpp
    src/core/instruction_lifter.cpp
    src/core/ssa_builder.cpp
    src/core/dataflow_analyzer.cpp
    src/core/control_flow_reconstructor.cpp
    src/core/cpp_ast.cpp
    src/core/expression_reconstructor.cpp
    src/core/cpp_codegen.cpp
    src/core/type_reconstructor.cpp
    src/core/function_reconstructor.cpp
    src/core/reconstruction_pipeline.cpp
    src/core/project_generator.cpp
    src/core/build_validator.cpp
    src/core/pipeline.cpp
)
target_include_directories(archaeologist_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(archaeologist_core PUBLIC
    nlohmann_json::nlohmann_json
    Zydis
    dbghelp
    bcrypt
    crypt32
    wintrust
    ole32
    oleaut32
)
target_compile_definitions(archaeologist_core PUBLIC
    ARCHAEOLOGIST_HAS_DIA=${ARCHAEOLOGIST_HAS_DIA}
)

if(ARCHAEOLOGIST_HAS_DIA)
    file(TO_CMAKE_PATH "${DIA_SDK_DIR}" DIA_SDK_DIR_NORM)
    target_include_directories(archaeologist_core PRIVATE "${DIA_SDK_DIR_NORM}/include")
    target_link_libraries(archaeologist_core PUBLIC "${DIA_SDK_DIR_NORM}/lib/amd64/diaguids.lib")
    target_compile_definitions(archaeologist_core PRIVATE
        ARCHAEOLOGIST_DIA_DLL_FALLBACK=L"${DIA_SDK_DIR_NORM}/bin/amd64/msdia140.dll"
    )
    if(EXISTS "${DIA_SDK_DIR_NORM}/bin/amd64/msdia140.dll")
        add_custom_command(TARGET archaeologist_core POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${DIA_SDK_DIR_NORM}/bin/amd64/msdia140.dll"
                "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/msdia140.dll"
            COMMENT "Copying msdia140.dll for zero-registration PDB analysis"
        )
    endif()
endif()

# 6. CLI Executable
add_executable(archaeologist-cli
    src/cli/main_cli.cpp
)
target_link_libraries(archaeologist-cli PRIVATE archaeologist_core)
target_compile_definitions(archaeologist-cli PRIVATE
    ARCHAEOLOGIST_CXX_COMPILER="${CMAKE_CXX_COMPILER}"
)

# 7. Standalone Desktop GUI Application (Win32 + DirectX 11 + Dear ImGui Docking)
add_executable(ABIArchaeologist WIN32
    src/gui/main_win32_dx11.cpp
    src/gui/app_ui.cpp
    src/gui/class_graph_canvas.cpp
)
    target_link_libraries(ABIArchaeologist PRIVATE
    archaeologist_core
    imgui_dx11
    comdlg32
    shell32
    windowscodecs
)

# 8. Sample Polymorphic C++20 Target Binary (for immediate testing & live GUI demo)
add_library(SampleGameEngine SHARED
    samples/sample_engine/sample_engine.cpp
)
if(MSVC)
    target_compile_options(SampleGameEngine PRIVATE /GR /Zi /O2 /Ob0)
    target_link_options(SampleGameEngine PRIVATE /DEBUG /OPT:NOREF /OPT:NOICF)
endif()

# Also copy a standalone "stripped" binary into bin/stripped/ without an adjacent PDB
add_custom_command(TARGET SampleGameEngine POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:SampleGameEngine>"
        "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped/SampleGameEngine_stripped.dll"
    COMMENT "Staging stripped sample binary for pure-binary reconstruction testing"
)

# 8B. Multi-Regime Compiler Benchmark Corpus (5 optimization / RTTI / LTCG regimes)
set(CORPUS_TARGETS "")
if(MSVC)
    function(add_corpus_dll TARGET_NAME COMPILE_FLAGS LINK_FLAGS)
        add_library(${TARGET_NAME} SHARED samples/corpus/corpus_hierarchy.cpp)
        set_target_properties(${TARGET_NAME} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/corpus"
            LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib/corpus"
            PDB_OUTPUT_DIRECTORY     "${CMAKE_BINARY_DIR}/bin/corpus"
        )
        foreach(OC DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
            set_target_properties(${TARGET_NAME} PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY_${OC} "${CMAKE_BINARY_DIR}/bin/corpus"
                LIBRARY_OUTPUT_DIRECTORY_${OC} "${CMAKE_BINARY_DIR}/lib/corpus"
                PDB_OUTPUT_DIRECTORY_${OC}     "${CMAKE_BINARY_DIR}/bin/corpus"
            )
        endforeach()
        target_compile_options(${TARGET_NAME} PRIVATE ${COMPILE_FLAGS})
        target_link_options(${TARGET_NAME} PRIVATE ${LINK_FLAGS})
        add_custom_command(TARGET ${TARGET_NAME} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/bin/corpus/stripped"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:${TARGET_NAME}>"
                "${CMAKE_BINARY_DIR}/bin/corpus/stripped/${TARGET_NAME}.dll"
        )
    endfunction()

    add_corpus_dll(Corpus_Od_Debug   "/Od;/Ob0;/GR;/Zi"      "/DEBUG;/INCREMENTAL")
    add_corpus_dll(Corpus_O1_Size    "/O1;/Os;/Ob1;/GR;/Zi"  "/DEBUG;/INCREMENTAL:NO;/OPT:REF;/OPT:ICF")
    add_corpus_dll(Corpus_O2_Inlined "/O2;/Ob2;/GR;/Zi"      "/DEBUG;/INCREMENTAL:NO;/OPT:REF;/OPT:ICF")
    add_corpus_dll(Corpus_LTCG       "/O2;/Ob2;/GL;/GR;/Zi"  "/DEBUG;/INCREMENTAL:NO;/LTCG;/OPT:REF;/OPT:ICF")
    add_corpus_dll(Corpus_NoRTTI     "/O2;/Ob2;/GR-;/Zi"     "/DEBUG;/INCREMENTAL:NO;/OPT:REF;/OPT:ICF")
    set(CORPUS_TARGETS Corpus_Od_Debug Corpus_O1_Size Corpus_O2_Inlined Corpus_LTCG Corpus_NoRTTI)
endif()

# 8C. v3 Evolution & Security Surface Fixtures (Engine v2.0, WDM Mock Driver .sys, and Native User-Mode NT .exe)
add_library(SampleGameEngine_v2 SHARED
    samples/sample_engine/sample_engine_v2.cpp
)
if(MSVC)
    target_compile_options(SampleGameEngine_v2 PRIVATE /GR /Zi /O2 /Ob0)
    target_link_options(SampleGameEngine_v2 PRIVATE /DEBUG /OPT:NOREF /OPT:NOICF)
endif()
add_custom_command(TARGET SampleGameEngine_v2 POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:SampleGameEngine_v2>"
        "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped/SampleGameEngine_v2_stripped.dll"
)

set(SECURITY_FIXTURE_TARGETS SampleGameEngine_v2)
if(MSVC)
    add_corpus_dll(Corpus_NoRTTI_v2  "/O2;/Ob2;/GR-;/Zi;-DCORPUS_V2_EVOLUTION=1" "/DEBUG;/INCREMENTAL:NO;/OPT:REF;/OPT:ICF")

    add_executable(SampleGameClient samples/sample_engine/sample_client.cpp)
    target_link_libraries(SampleGameClient PRIVATE SampleGameEngine ntdll)
    target_compile_options(SampleGameClient PRIVATE /O2 /Ob0 /Zi)
    target_link_options(SampleGameClient PRIVATE /DEBUG /OPT:NOREF /OPT:NOICF)

    # Adversarial CFG, Hungarian matching & VTable-reorder evaluation fixtures (v1 & v2, RTTI + /GR-)
    function(add_adversarial_dll TARGET_NAME COMPILE_FLAGS LINK_FLAGS)
        add_library(${TARGET_NAME} SHARED samples/corpus/adversarial_cfg.cpp)
        set_target_properties(${TARGET_NAME} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin/corpus"
            LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib/corpus"
            PDB_OUTPUT_DIRECTORY     "${CMAKE_BINARY_DIR}/bin/corpus"
        )
        foreach(OC DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
            set_target_properties(${TARGET_NAME} PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY_${OC} "${CMAKE_BINARY_DIR}/bin/corpus"
                LIBRARY_OUTPUT_DIRECTORY_${OC} "${CMAKE_BINARY_DIR}/lib/corpus"
                PDB_OUTPUT_DIRECTORY_${OC}     "${CMAKE_BINARY_DIR}/bin/corpus"
            )
        endforeach()
        target_compile_options(${TARGET_NAME} PRIVATE ${COMPILE_FLAGS})
        target_link_options(${TARGET_NAME} PRIVATE ${LINK_FLAGS})
        add_custom_command(TARGET ${TARGET_NAME} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/bin/corpus/stripped"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:${TARGET_NAME}>"
                "${CMAKE_BINARY_DIR}/bin/corpus/stripped/${TARGET_NAME}.dll"
        )
    endfunction()
    add_adversarial_dll(AdversarialCFG_v1        "/O2;/Ob0;/GR;/Zi"                       "/DEBUG;/INCREMENTAL:NO;/OPT:NOREF;/OPT:NOICF")
    add_adversarial_dll(AdversarialCFG_v2        "/O2;/Ob0;/GR;/Zi;-DADVERSARIAL_V2=1"    "/DEBUG;/INCREMENTAL:NO;/OPT:NOREF;/OPT:NOICF")
    add_adversarial_dll(AdversarialCFG_NoRTTI_v1 "/O2;/Ob0;/GR-;/Zi"                      "/DEBUG;/INCREMENTAL:NO;/OPT:NOREF;/OPT:NOICF")
    add_adversarial_dll(AdversarialCFG_NoRTTI_v2 "/O2;/Ob0;/GR-;/Zi;-DADVERSARIAL_V2=1"   "/DEBUG;/INCREMENTAL:NO;/OPT:NOREF;/OPT:NOICF")

    # v4 Native Binary-to-C++ Reconstruction Ground-Truth Corpus
    add_library(V4ReconCorpus SHARED samples/corpus/v4_reconstruction_corpus.cpp)
    target_compile_options(V4ReconCorpus PRIVATE /GR /Zi /O2 /Ob0)
    target_link_options(V4ReconCorpus PRIVATE /DEBUG /OPT:NOREF /OPT:NOICF)
    add_custom_command(TARGET V4ReconCorpus POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:V4ReconCorpus>"
            "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped/V4ReconCorpus_stripped.dll"
    )

    add_library(SampleMockDriver SHARED samples/mock_driver/mock_driver.cpp)
    set_target_properties(SampleMockDriver PROPERTIES SUFFIX ".sys")
    target_compile_options(SampleMockDriver PRIVATE /GS- /O2 /Ob0 /Zl)
    target_link_options(SampleMockDriver PRIVATE /SUBSYSTEM:NATIVE /NODEFAULTLIB /ENTRY:GsDriverEntry /OPT:NOREF /OPT:NOICF)

    add_executable(SampleNativeUserNT samples/mock_driver/native_user_nt.cpp)
    target_compile_options(SampleNativeUserNT PRIVATE /GS- /O2 /Ob0 /Zl)
    target_link_options(SampleNativeUserNT PRIVATE /SUBSYSTEM:NATIVE /NODEFAULTLIB /ENTRY:NativeProcessStartup /OPT:NOREF)
    target_link_libraries(SampleNativeUserNT PRIVATE ntdll)

    # v4 Proof Fixture DLL (class with private fields, ctor, dtor, getter/setter, arithmetic, if/else, loop, call)
    add_library(ProofFixture SHARED samples/corpus/proof_fixture.cpp)
    target_compile_options(ProofFixture PRIVATE /GR /Zi /O2 /Ob0)
    target_link_options(ProofFixture PRIVATE /DEBUG /OPT:NOREF /OPT:NOICF)
    add_custom_command(TARGET ProofFixture POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:ProofFixture>"
            "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/stripped/ProofFixture_stripped.dll"
    )

    list(APPEND SECURITY_FIXTURE_TARGETS
        Corpus_NoRTTI_v2 SampleGameClient SampleMockDriver SampleNativeUserNT
        AdversarialCFG_v1 AdversarialCFG_v2 AdversarialCFG_NoRTTI_v1 AdversarialCFG_NoRTTI_v2
        V4ReconCorpus ProofFixture)
endif()

# 9. Automated End-to-End Test Suite
enable_testing()
add_executable(archaeologist-tests
    tests/test_archaeologist.cpp
)
target_link_libraries(archaeologist-tests PRIVATE archaeologist_core)
add_dependencies(archaeologist-tests SampleGameEngine ${CORPUS_TARGETS} ${SECURITY_FIXTURE_TARGETS} archaeologist-cli)
target_compile_definitions(archaeologist-tests PRIVATE
    ARCHAEOLOGIST_CXX_COMPILER="${CMAKE_CXX_COMPILER}"
    ARCHAEOLOGIST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
add_test(NAME archaeologist_e2e_suite COMMAND archaeologist-tests)
