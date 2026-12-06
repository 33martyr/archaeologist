"""
ABI Archaeologist — IDAPython 7.x / 8.x / 9.x Exporter Bridge
Usage inside IDA Pro:
  File -> Script file... -> select `ida_export_archaeologist.py`
Exports user-named functions, prototypes, and local C++ structs/classes to `.ida_arch.json`
for direct import into ABI Archaeologist (GUI or CLI `--ida <file.json>`).
"""

import json
import ida_Auto
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_nalt
import ida_name
import ida_typeinf
import idautils

# Compatibility across IDA 7.x / 8.x / 9.x struct APIs
try:
    import ida_struct
    HAS_IDA_STRUCT = True
except ImportError:
    HAS_IDA_STRUCT = False


def export_for_archaeologist(out_path: str) -> None:
    image_base = ida_nalt.get_imagebase()
    functions_out = []

    for func_ea in idautils.Functions():
        name = ida_name.get_ea_name(func_ea)
        if not name or name.startswith(("sub_", "nullsub_", "j_nullsub_")):
            continue

        rva = func_ea - image_base
        entry = {
            "rva": f"0x{rva:X}",
            "name": name,
        }

        tinfo = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tinfo, func_ea) and tinfo.is_func():
            func_data = ida_typeinf.func_type_data_t()
            if tinfo.get_func_details(func_data):
                entry["return_type"] = str(func_data.rettype)
                params = []
                # Skip implicit `this` parameter on __thiscall / member functions
                start_idx = 1 if func_data.size() > 0 and func_data[0].name == "this" else 0
                for i in range(start_idx, func_data.size()):
                    arg = func_data[i]
                    params.append({
                        "type": str(arg.type),
                        "name": arg.name or f"arg{i - start_idx + 1}",
                    })
                entry["params"] = params

        functions_out.append(entry)

    classes_out = []
    til = ida_typeinf.get_idati()
    if til is not None:
        ordinal_limit = ida_typeinf.get_ordinal_qty(til)
        for ordinal in range(1, ordinal_limit):
            tinfo = ida_typeinf.tinfo_t()
            if not tinfo.get_numbered_type(til, ordinal):
                continue
            if not tinfo.is_struct():
                continue

            tname = tinfo.get_type_name()
            if not tname or tname.startswith(("_", "tag", "$")):
                continue

            udt_data = ida_typeinf.udt_type_data_t()
            if not tinfo.get_udt_details(udt_data):
                continue

            fields = []
            for udm in udt_data:
                if udm.is_baseclass():
                    continue
                byte_off = udm.offset // 8
                byte_sz = max(1, udm.size // 8)
                if udm.name and not udm.name.startswith(("__vftable", "vftable")):
                    fields.append({
                        "offset": byte_off,
                        "size": byte_sz,
                        "name": udm.name,
                        "type": str(udm.type),
                    })

            classes_out.append({
                "name": tname,
                "size": tinfo.get_size(),
                "fields": fields,
            })

    payload = {
        "schema": "abi_archaeologist_ida_v1",
        "image_base": f"0x{image_base:X}",
        "functions": functions_out,
        "classes": classes_out,
    }

    with open(out_path, "w", encoding="utf-8") as fp:
        json.dump(payload, fp, indent=2)

    print(f"[ABI Archaeologist] Exported {len(functions_out)} functions and {len(classes_out)} structs -> {out_path}")


if __name__ == "__main__":
    dest = ida_kernwin.ask_file(True, "*.ida_arch.json", "Export ABI Archaeologist JSON")
    if dest:
        export_for_archaeologist(dest)
