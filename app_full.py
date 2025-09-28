import asyncio
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

import gradio as gr

from native_tools import file_info, run_strings, run_binwalk, pe_parse, elf_parse
from aggregation import aggregate, write_aggregate_json, write_report_md, create_export_zip
from ai_enhance import generate_project
from ghidra_headless import run_ghidra, ghidra_available

ANDROID_NS = "http://schemas.android.com/apk/res/android"

def _android_attr(el, key, default=None):
    return el.attrib.get(f"{{{ANDROID_NS}}}{key}", default)

# --- APK helper (condensed) ---
import xml.etree.ElementTree as ET
class APKOrchestrator:
    def __init__(self):
        from shutil import which
        self.available_tools = {b: which(b) is not None for b in ["apktool", "jadx", "file", "strings", "binwalk"]}

    async def _exec(self, cmd, timeout=2400):
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(p.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            p.kill()
            raise
        return p.returncode, out.decode(errors="ignore"), err.decode(errors="ignore")

    def _parse_manifest(self, path: Path) -> Dict:
        try:
            root = ET.parse(str(path)).getroot()
            pkg = root.attrib.get("package")
            uses_sdk = root.find("uses-sdk")
            min_sdk = _android_attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None
            target_sdk = _android_attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None
            permissions = []
            for p in root.findall("uses-permission"):
                n = _android_attr(p, "name")
                if n: permissions.append(n)
            app = root.find("application")
            comps = {"activities": [], "services": [], "receivers": [], "providers": []}
            def full(n):
                if not n: return n
                return pkg + n if n.startswith(".") else n
            if app is not None:
                for tag in ["activity", "service", "receiver", "provider"]:
                    for c in app.findall(tag):
                        key = tag + "s"
                        comps[key].append({"name": full(_android_attr(c, "name")), "exported": _android_attr(c, "exported")})
            return {"package": pkg, "minSdk": min_sdk, "targetSdk": target_sdk, "permissions": sorted(set(permissions)), "components": comps}
        except Exception as e:
            return {"error": f"manifest parse failed: {e}"}

    async def run_apk(self, apk_path: str, depth: str, work_dir: Path) -> Dict:
        results = {}
        if self.available_tools.get("apktool"):
            out_dir = work_dir / "apktool"
            out_dir.mkdir(exist_ok=True, parents=True)
            cmd = ["apktool", "d", "-f", "-o", str(out_dir)]
            if depth == "Quick Scan":
                cmd.append("-r")
            cmd.append(apk_path)
            rc, out, err = await self._exec(cmd)
            if rc == 0:
                manifest = self._parse_manifest(out_dir / "AndroidManifest.xml")
                smali_count = sum(1 for _ in out_dir.rglob("*.smali"))
                res_dir = out_dir / "res"
                drawables = sum(1 for _ in res_dir.rglob("*.png")) if res_dir.exists() else 0
                layouts = sum(1 for _ in res_dir.rglob("layout/*.xml")) if res_dir.exists() else 0
                results["apktool"] = {"status": "success", "manifest": manifest, "smali_files": smali_count, "resources": {"drawables": drawables, "layouts": layouts}, "output_directory": str(out_dir)}
            else:
                results["apktool"] = {"status": "failed", "stderr": err[-2000:]}
        if self.available_tools.get("jadx"):
            out_dir = work_dir / "jadx"
            out_dir.mkdir(exist_ok=True, parents=True)
            cmd = ["jadx", "-d", str(out_dir), "--show-bad-code"]
            if depth != "Quick Scan": cmd += ["--deobf"]
            rc, out, err = await self._exec(cmd + [apk_path], timeout=3600)
            if rc == 0:
                sources = out_dir / "sources"
                pkg_counts = {}
                total = 0
                for fp in sources.rglob("*.java"):
                    total += 1
                    pkg = "unknown"
                    try:
                        with fp.open("r", errors="ignore", encoding="utf-8") as f:
                            for _ in range(5):
                                line = f.readline()
                                if not line: break
                                m = re.match(r"\s*package\s+([a-zA-Z0-9_.]+)\s*;", line)
                                if m:
                                    pkg = m.group(1); break
                    except Exception:
                        pass
                    pkg_counts[pkg] = pkg_counts.get(pkg, 0) + 1
                results["jadx"] = {"status": "success", "output_directory": str(out_dir), "java_packages": {"total_java_files": total, "top_packages": sorted([{"package": k, "count": v} for k, v in pkg_counts.items()], key=lambda x: x["count"], reverse=True)[:50]}}
            else:
                results["jadx"] = {"status": "failed", "stderr": err[-2000:]}
        return results

apk = APKOrchestrator()

# --- App (Full) ---
with gr.Blocks(title="Coder Heaven - Full (Ghidra + LLM CLI)") as demo:
    gr.Markdown("## 🛡️ Coder Heaven — Full: Ghidra + Qwen/Gemini CLI + Export")
    tools_avail = {
        **apk.available_tools,
        "ghidra": ghidra_available(),
        "qwen_cli": True,
        "gemini_cli": True
    }
    tool_status = gr.JSON(label="🛠️ Available Tools", value=tools_avail)

    with gr.Row():
        with gr.Column(scale=1):
            bin_file = gr.File(label="Upload Binary (.apk / .exe / .dll / .so / .elf / .bin)", file_count="single")
            depth = gr.Radio(["Quick Scan", "Standard Analysis", "Deep Dive"], value="Standard Analysis", label="Analysis Depth")
            chosen = gr.CheckboxGroup(choices=["apktool", "jadx", "strings", "binwalk", "ghidra"], value=["apktool", "jadx", "strings", "binwalk", "ghidra"], label="Select Tools")
            llm_provider = gr.Radio(choices=["None", "Qwen Code (CLI)", "Gemini (CLI)", "Both"], value="None", label="LLM Provider (optional)")
            target = gr.Dropdown(choices=["React Native + Expo", "Flutter + Dart"], value="React Native + Expo", label="Target Framework")
            features = gr.CheckboxGroup(choices=["Modern UI/UX Design", "TypeScript Conversion", "Unit Tests Generation", "API Documentation", "Error Handling", "Performance Optimization", "Accessibility Features", "Dark/Light Theme", "Responsive Design", "Offline Support"], value=["Modern UI/UX Design", "Unit Tests Generation"], label="Enhancements")
            go = gr.Button("🚀 Analyze & Generate", variant="primary")
        with gr.Column(scale=2):
            progress = gr.Textbox(label="Progress", lines=14, interactive=False)
            agg_json = gr.JSON(label="Aggregated Summary")

    with gr.Tab("📱 Android"):
        manifest_json = gr.JSON(label="AndroidManifest")
        components_json = gr.JSON(label="Components")
        smali_count = gr.Number(label="Smali Files", interactive=False)
        packages_json = gr.JSON(label="Java Packages (JADX)")

    with gr.Tab("🖥️ Native"):
        fileinfo_json = gr.JSON(label="File Info")
        imports_exports = gr.JSON(label="Imports/Exports")
        disasm_preview = gr.Code(label="Disassembly Preview", language="asm", lines=24)
        strings_preview = gr.Textbox(label="Strings Preview", lines=10)
        binwalk_json = gr.JSON(label="Binwalk Extraction")

    with gr.Tab("🛡️ Ghidra"):
        ghidra_summary = gr.JSON(label="Ghidra Summary (JSON)")
        function_selector = gr.Dropdown(label="Select Function to View", choices=[], value=None)
        decomp_preview = gr.Code(label="Decompiled Function (Ghidra)", language="c", lines=26)
        ghidra_strings = gr.Textbox(label="Ghidra Strings (preview)", lines=12)

    with gr.Tab("🤖 AI Enhancement"):
        gen_json = gr.JSON(label="Generated Project Structure")
        llm_notes = gr.Markdown("LLM Notes will appear here (if provider selected).")

    with gr.Tab("📦 Export"):
        export_btn = gr.Button("📦 Export ZIP (Artifacts + Generated App)")
        export_status = gr.Textbox(label="Export Status", lines=5)
        download_zip = gr.File(label="Download ZIP", visible=False)

    state_agg = gr.State({})
    state_results = gr.State({})
    state_workspace = gr.State("")
    state_ghidra_map = gr.State({})

    async def analyze_and_generate(blob, sel_tools, depth, target, features, llm_provider):
        if not blob:
            return "Please upload a file.", {}, {}, {}, 0, {}, {}, "", "", {}, {}, {}, "", {}, gr.Dropdown.update(choices=[]), "", {}, {}, "_No LLM notes generated_"
        path = blob if isinstance(blob, str) else getattr(blob, "name", None)
        workspace = Path(tempfile.mkdtemp(prefix="coder_heaven_full_"))
        updates = []
        def log(m): updates.append(m)
        info = file_info(path)
        desc = (info.get("description") or "").lower()
        results = {"file_info": info, "work_dir": str(workspace)}
        # Android or Native
        if path.lower().endswith(".apk") or "android" in desc or "java archive" in desc:
            log("📦 Android: APKTool + JADX")
            results.update(await apk.run_apk(path, depth, workspace))
            if "ghidra" in (sel_tools or []) and ghidra_available():
                try:
                    apk_out = results.get("apktool", {}).get("output_directory")
                    so_files = sorted(Path(apk_out).glob("lib/**/**/*.so"), key=lambda p: p.stat().st_size if p.is_file() else 0, reverse=True)
                    if so_files:
                        target_so = str(so_files[0])
                        log(f"🛡️ Ghidra: analyzing native lib {Path(target_so).name}")
                        gh = run_ghidra(target_so, workspace, max_decompile=250)
                        results["ghidra"] = gh
                    else:
                        log("🛡️ Ghidra: no .so found in APK")
                except Exception as e:
                    log(f"Ghidra error: {e}")
        else:
            log("🖥️ Native: PE/ELF + Strings + Binwalk")
            native = {"file_info": info}
            if "strings" in (sel_tools or []):
                native["strings"] = run_strings(path)
            if "binwalk" in (sel_tools or []):
                native["binwalk"] = run_binwalk(path, workspace)
            if any(k in (desc + " " + path.lower()) for k in ["pe32", "pe32+", ".exe", ".dll", "ms windows"]):
                native["pe"] = pe_parse(path)
            elif any(k in (desc + " " + path.lower()) for k in ["elf", ".so", ".elf", ".o"]):
                native["elf"] = elf_parse(path)
            results["native"] = native
            if "ghidra" in (sel_tools or []) and ghidra_available():
                log("🛡️ Ghidra: analyzing uploaded binary")
                gh = run_ghidra(path, workspace, max_decompile=250)
                results["ghidra"] = gh

        agg = aggregate(results)
        log("🎯 Generating modern app scaffolding...")
        gen = generate_project(agg, target, features or [], workspace)

        notes_md = ""
        if llm_provider and llm_provider != "None":
            notes_dir = Path(agg.get("meta", {}).get("work_dir")) / "generated_app" / "docs"
            notes_dir.mkdir(parents=True, exist_ok=True)
            prompt = "# Reverse Engineering Summary (truncated)\n\n" + json.dumps(agg, indent=2)[:60000] + "\n\nTasks:\n- Summarize architecture and components.\n- List endpoints and suspected API usage.\n- Suggest modernization refactors.\n- Outline test plan.\n"
            prompt_file = notes_dir / "prompt.txt"
            prompt_file.write_text(prompt, encoding="utf-8")
            if "Qwen" in llm_provider:
                try:
                    import subprocess
                    r = subprocess.run(["python3", "qwen_cli.py", "--prompt-file", str(prompt_file)], capture_output=True, text=True, timeout=600)
                    txt = r.stdout
                    (notes_dir / "LLM_NOTES_QWEN.md").write_text(txt, encoding="utf-8")
                    notes_md += "### Qwen Notes\n\n" + (txt[:4000] or "_(empty)_") + "\n\n"
                except Exception as e:
                    notes_md += f"Qwen CLI error: {e}\n"
            if "Gemini" in llm_provider:
                try:
                    import subprocess
                    r = subprocess.run(["python3", "gemini_cli.py", "--prompt-file", str(prompt_file)], capture_output=True, text=True, timeout=600)
                    txt = r.stdout
                    (notes_dir / "LLM_NOTES_GEMINI.md").write_text(txt, encoding="utf-8")
                    notes_md += "### Gemini Notes\n\n" + (txt[:4000] or "_(empty)_") + "\n"
                except Exception as e:
                    notes_md += f"Gemini CLI error: {e}\n"

        manifest = results.get("apktool", {}).get("manifest", {})
        comps = manifest.get("components", {})
        smali = results.get("apktool", {}).get("smali_files", 0)
        pkgs = results.get("jadx", {}).get("java_packages", {})
        ninfo = results.get("native", {}).get("file_info", {})
        strings = "\n".join(results.get("native", {}).get("strings", {}).get("preview", []) or [])
        binw = results.get("native", {}).get("binwalk", {})
        imports_exports_data = {}
        disasm = []
        if "pe" in results.get("native", {}):
            pe = results["native"]["pe"]
            imports_exports_data = {"imports_count": pe.get("imports_count"), "exports_count": pe.get("exports_count"), "imports_preview": pe.get("imports_preview"), "exports_preview": pe.get("exports_preview"), "arch": pe.get("arch")}
            disasm = pe.get("disasm_preview", [])
        elif "elf" in results.get("native", {}):
            el = results["native"]["elf"]
            imports_exports_data = {"imports_count": el.get("imports_count"), "exports_count": el.get("exports_count"), "imports_preview": el.get("imports_preview"), "exports_preview": el.get("exports_preview"), "arch": el.get("arch")}
            disasm = el.get("disasm_preview", [])

        gsum = results.get("ghidra", {}).get("summary", {})
        ghidra_funcs = [f.get("name") + " @ " + f.get("entry") for f in (gsum.get("functions") or [])]
        ghidra_map = {}
        out_dir = results.get("ghidra", {}).get("output_dir")
        if out_dir and gsum:
            for f in gsum.get("functions") or []:
                if f.get("decomp_file"):
                    ghidra_map[f.get("name") + " @ " + f.get("entry")] = str(Path(out_dir) / f.get("decomp_file"))
        g_strings = "\n".join([(s.get("address","") + "  " + s.get("value","")) for s in (gsum.get("strings_preview") or [])])

        progress_text = "\n".join(updates + ["✅ Done"])
        return (
            progress_text,
            agg,
            manifest,
            comps,
            smali,
            pkgs,
            ninfo,
            imports_exports_data,
            "\n".join(disasm),
            strings,
            binw,
            results,
            str(workspace),
            gsum,
            gr.Dropdown.update(choices=ghidra_funcs, value=ghidra_funcs[0] if ghidra_funcs else None),
            g_strings,
            ghidra_map,
            gen,
            notes_md or "_No LLM notes generated_"
        )

    def load_decomp(sel, ghidra_map):
        if not sel or not ghidra_map: return ""
        fp = ghidra_map.get(sel)
        if not fp or not Path(fp).exists():
            return f"Not found: {fp}"
        try:
            return Path(fp).read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return Path(fp).read_text(errors="ignore")

    def export_zip(agg):
        if not agg: return "No analysis yet.", None
        reports_dir = Path(agg.get("meta", {}).get("work_dir")) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        write_aggregate_json(agg, reports_dir)
        write_report_md(agg, reports_dir)
        zip_path = create_export_zip(agg, reports_dir)
        return f"Export created at {zip_path}", str(zip_path)

    go.click(
        analyze_and_generate,
        inputs=[bin_file, chosen, depth, target, features, llm_provider],
        outputs=[
            progress, agg_json,
            manifest_json, components_json, smali_count, packages_json,
            fileinfo_json, imports_exports, disasm_preview, strings_preview, binwalk_json,
            state_results, state_workspace,
            ghidra_summary, function_selector, ghidra_strings, state_ghidra_map,
            gen_json, llm_notes
        ]
    )

    function_selector.change(load_decomp, inputs=[function_selector, state_ghidra_map], outputs=[decomp_preview])
    export_btn.click(export_zip, inputs=[agg_json], outputs=[export_status, download_zip])

if __name__ == "__main__":
    demo.queue().launch(server_name="0.0.0.0", server_port=7860)