# export_summary.py - Ghidra headless script
#@category CoderHeaven

import os
import re
import json
from java.lang import String
from ghidra.app.decompiler import DecompInterface
from ghidra.program.util import DefinedDataIterator
from ghidra.program.model.symbol import SymbolType

def ensure_dir(p):
    try:
        if not os.path.exists(p):
            os.makedirs(p)
    except Exception:
        pass

def sanitize_name(s):
    try:
        return re.sub(r'[^A-Za-z0-9_.-]+', '_', s or "")
    except Exception:
        return "fn"

def export_strings(prog, limit=10000):
    arr = []
    try:
        for data in DefinedDataIterator.definedStrings(prog):
            try:
                val = String.valueOf(data.getValue())
                if val and len(val) >= 4:
                    arr.append({
                        "address": str(data.getMinAddress()),
                        "value": str(val)[:4096]
                    })
                    if len(arr) >= limit:
                        break
            except Exception:
                continue
    except Exception:
        pass
    return arr

def export_imports(prog, limit=20000):
    arr = []
    try:
        st = prog.getSymbolTable()
        it = st.getAllSymbols(True)
        while it.hasNext() and len(arr) < limit:
            sym = it.next()
            try:
                if sym.getSymbolType() == SymbolType.EXTERNAL:
                    lib = sym.getParentNamespace().getName() if sym.getParentNamespace() else None
                    arr.append({
                        "name": sym.name(True),
                        "library": lib
                    })
            except Exception:
                continue
    except Exception:
        pass
    return arr[:limit]

def main():
    out_dir = None
    max_decompile = 250
    try:
        if len(getScriptArgs()) >= 1:
            out_dir = getScriptArgs()[0]
        if len(getScriptArgs()) >= 2:
            try:
                max_decompile = int(getScriptArgs()[1])
            except Exception:
                pass
    except Exception:
        pass

    if out_dir is None:
        printerr("No output directory specified to export_summary.py")
        printerr("Usage: export_summary.py <output_dir> [max_decompile]")
        return

    ensure_dir(out_dir)
    decomp_dir = os.path.join(out_dir, "decomp")
    ensure_dir(decomp_dir)

    prog = currentProgram
    fm = prog.getFunctionManager()

    meta = {
        "program_name": str(prog.getName()),
        "image_base": str(prog.getImageBase()),
        "min_address": str(prog.getMinAddress()),
        "max_address": str(prog.getMaxAddress()),
        "language_id": str(prog.getLanguageID()),
        "compiler_spec": str(prog.getCompilerSpec().getCompilerSpecID())
    }

    funcs_info = []
    count = 0
    ifc = DecompInterface()
    ifc.openProgram(prog)

    it = fm.getFunctions(True)
    while it.hasNext():
        f = it.next()
        try:
            info = {
                "name": f.getName(),
                "entry": str(f.getEntryPoint()),
                "size": int(f.getBody().getNumAddresses()),
                "is_thunk": bool(f.isThunk()),
                "is_external": bool(f.isExternal()),
            }
            if count < max_decompile and not f.isExternal():
                try:
                    res = ifc.decompileFunction(f, 60, monitor)
                    df = res.getDecompiledFunction()
                    if df is not None:
                        code = df.getC()
                        fname = "%s_%s.c" % (sanitize_name(info["entry"]), sanitize_name(info["name"]))
                        fp = os.path.join(decomp_dir, fname)
                        try:
                            with open(fp, "w") as w:
                                w.write(code)
                            info["decomp_file"] = "decomp/" + fname
                        except Exception:
                            pass
                except Exception:
                    pass
                count += 1
            funcs_info.append(info)
        except Exception:
            continue

    strs = export_strings(prog)
    imps = export_imports(prog)

    out = {
        "program": meta,
        "functions_count": len(funcs_info),
        "functions": funcs_info,
        "strings_count": len(strs),
        "strings_preview": strs[:500],
        "imports_preview": imps[:500]
    }

    with open(os.path.join(out_dir, "ghidra_summary.json"), "w") as f:
        f.write(json.dumps(out, indent=2))

if __name__ == "__main__":
    main()