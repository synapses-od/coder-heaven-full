import os
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pefile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_ARCH_ARM, CS_MODE_ARM, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

def run_cmd(cmd: List[str], timeout: int = 180, cwd: Optional[str] = None) -> Tuple[int, str, str]:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out.decode(errors="ignore"), err.decode(errors="ignore")
    return p.returncode, out.decode(errors="ignore"), err.decode(errors="ignore")

def file_info(path: str) -> Dict:
    rc1, mime_out, _ = run_cmd(["file", "-b", "--mime-type", path], timeout=10)
    rc2, desc_out, _ = run_cmd(["file", "-b", path], timeout=10)
    return {
        "path": path,
        "size_bytes": os.path.getsize(path),
        "mime_type": mime_out.strip() if rc1 == 0 else None,
        "description": desc_out.strip() if rc2 == 0 else None,
    }

def run_strings(path: str, max_lines: int = 500) -> Dict:
    rc, out, err = run_cmd(["strings", "-a", "-t", "x", path], timeout=60)
    lines = out.splitlines()[:max_lines] if rc == 0 else []
    return {
        "status": "success" if rc == 0 else "failed",
        "preview": lines,
        "count_previewed": len(lines),
        "error": err[:2000] if rc != 0 else None
    }

def run_binwalk(path: str, work_dir: Path) -> Dict:
    out_dir = work_dir / f"binwalk_{Path(path).name}"
    out_dir.mkdir(parents=True, exist_ok=True)
    rc, out, err = run_cmd(["binwalk", "-e", "-M", "-r", path], cwd=str(out_dir), timeout=600)
    extracted = []
    for p in out_dir.glob("**/*"):
        if p.is_file():
            extracted.append(str(p.relative_to(out_dir)))
    return {
        "status": "success" if rc == 0 else "partial",
        "output_dir": str(out_dir),
        "extracted_files_count": len(extracted),
        "extracted_preview": extracted[:100],
        "raw_tail": (out or err)[-4000:]
    }

def _cs_pe(machine: int):
    IMAGE_FILE_MACHINE_I386 = 0x14c
    IMAGE_FILE_MACHINE_AMD64 = 0x8664
    IMAGE_FILE_MACHINE_ARM = 0x1c0
    IMAGE_FILE_MACHINE_ARM64 = 0xaa64
    if machine == IMAGE_FILE_MACHINE_I386:
        return Cs(CS_ARCH_X86, CS_MODE_32)
    if machine == IMAGE_FILE_MACHINE_AMD64:
        return Cs(CS_ARCH_X86, CS_MODE_64)
    if machine == IMAGE_FILE_MACHINE_ARM:
        return Cs(CS_ARCH_ARM, CS_MODE_ARM)
    if machine == IMAGE_FILE_MACHINE_ARM64:
        return Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return None

def pe_parse(path: str) -> Dict:
    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as e:
        return {"error": f"pefile load failed: {e}"}
    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode(errors="ignore") if entry.dll else None
            for imp in entry.imports or []:
                name = imp.name.decode(errors="ignore") if imp.name else f"ordinal_{imp.ordinal}"
                imports.append({"dll": dll, "name": name, "address": hex(imp.address) if imp.address else None})
    exports = []
    if getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols or []:
            name = sym.name.decode(errors="ignore") if sym.name else f"ordinal_{sym.ordinal}"
            exports.append({"name": name, "address": hex(pe.OPTIONAL_HEADER.ImageBase + sym.address) if sym.address else None})
    preview = []
    try:
        entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        entry_off = pe.get_offset_from_rva(entry_rva)
        with open(path, "rb") as f:
            f.seek(entry_off)
            code = f.read(512)
        md = _cs_pe(pe.FILE_HEADER.Machine)
        if md:
            addr = pe.OPTIONAL_HEADER.ImageBase + entry_rva
            for i, ins in enumerate(md.disasm(code, addr)):
                preview.append(f"{ins.address:016x}: {ins.mnemonic} {ins.op_str}")
                if i >= 50:
                    break
    except Exception:
        pass
    return {
        "imports_count": len(imports),
        "exports_count": len(exports),
        "imports_preview": imports[:100],
        "exports_preview": exports[:100],
        "disasm_preview": preview,
        "arch": hex(pe.FILE_HEADER.Machine)
    }

def _cs_elf(elf: ELFFile):
    EM_X86_64 = 62
    EM_386 = 3
    EM_AARCH64 = 183
    EM_ARM = 40
    e_machine = elf['e_machine']
    if e_machine == EM_386:
        return Cs(CS_ARCH_X86, CS_MODE_32)
    if e_machine == EM_X86_64:
        return Cs(CS_ARCH_X86, CS_MODE_64)
    if e_machine == EM_ARM:
        return Cs(CS_ARCH_ARM, CS_MODE_ARM)
    if e_machine == EM_AARCH64:
        return Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return None

def elf_parse(path: str) -> Dict:
    imports = []
    exports = []
    preview = []
    arch = None
    try:
        with open(path, "rb") as f:
            elf = ELFFile(f)
            arch = elf["e_machine"]
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym:
                for sym in dynsym.iter_symbols():
                    if sym["st_shndx"] == "SHN_UNDEF":
                        name = sym.name
                        if name:
                            imports.append({"name": name})
                    else:
                        if sym["st_info"]["type"] == "STT_FUNC" and sym.entry["st_value"] != 0:
                            exports.append({"name": sym.name, "value": hex(sym.entry["st_value"])})
            e_entry = elf.header["e_entry"]
            for seg in elf.iter_segments():
                ph = seg.header
                vaddr = ph.p_vaddr
                memsz = ph.p_memsz
                off = ph.p_offset
                if e_entry >= vaddr and e_entry < vaddr + memsz:
                    rel = e_entry - vaddr
                    f.seek(off + rel)
                    code = f.read(512)
                    md = _cs_elf(elf)
                    if md:
                        for i, ins in enumerate(md.disasm(code, e_entry)):
                            preview.append(f"{ins.address:016x}: {ins.mnemonic} {ins.op_str}")
                            if i >= 50:
                                break
                    break
    except Exception as e:
        return {"error": f"elf parse failed: {e}"}
    return {
        "imports_count": len(imports),
        "exports_count": len(exports),
        "imports_preview": imports[:100],
        "exports_preview": exports[:100],
        "disasm_preview": preview,
        "arch": arch,
    }