import json
import os
import subprocess
from pathlib import Path
from typing import Dict, Tuple

GHIDRA_HEADLESS = os.environ.get("GHIDRA_HEADLESS", "/opt/ghidra/support/analyzeHeadless")

def run_cmd(cmd, cwd=None, timeout=7200) -> Tuple[int, str, str]:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        return 124, out.decode(errors="ignore"), err.decode(errors="ignore")
    return p.returncode, out.decode(errors="ignore"), err.decode(errors="ignore")

def run_ghidra(binary_path: str, work_dir: Path, max_decompile: int = 250) -> Dict:
    scripts_dir = Path(__file__).parent / "ghidra_scripts"
    out_dir = work_dir / "ghidra_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    proj_dir = work_dir / "ghidra_project"
    proj_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        GHIDRA_HEADLESS,
        str(proj_dir),
        "CoderHeavenProject",
        "-import", binary_path,
        "-overwrite",
        "-scriptPath", str(scripts_dir),
        "-postScript", "export_summary.py", str(out_dir), str(max_decompile),
        "-deleteProject"
    ]
    rc, out, err = run_cmd(cmd, timeout=7200)
    summary_path = out_dir / "ghidra_summary.json"
    result = {
        "status": "success" if rc == 0 and summary_path.exists() else "partial",
        "output_dir": str(out_dir),
        "raw_tail": (out or err)[-4000:]
    }
    if summary_path.exists():
        try:
            data = json.loads(summary_path.read_text(encoding="utf-8"))
            result["summary"] = data
        except Exception as e:
            result["error"] = f"failed to parse summary: {e}"
    else:
        result["error"] = "ghidra_summary.json not found"
    return result

def ghidra_available() -> bool:
    p = Path(GHIDRA_HEADLESS)
    return p.exists() and os.access(p, os.X_OK)