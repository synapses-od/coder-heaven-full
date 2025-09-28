This is a complete, working Gradio application demonstrating the AI-Powered Debugging and Compilation workflow using a multi-file, modular structure with streaming and asynchronous operations for a realistic user experience.

### Mock Project Setup

To test the application, you need to create a simple mock `.zip` file named `mock_project.zip`. The application logic looks for files within the archive.

**1. Create a mock Python project file (e.g., `app.py`):**
```python
# app.py
def welcome():
    print("Starting application")
    # Intentional simulated syntax error:
    if True
        print("This is a test")

welcome()
```
**2. Zip it up:** Create `mock_project.zip` containing `app.py`.

---

### File Structure

```
.
├── app.py
├── config.py
├── models.py
├── utils.py
└── requirements.txt
```

---

### === config.py ===
```python
# config.py

# Global configuration constants
SUPPORTED_LANGUAGES = ["Python", "JavaScript", "Java", "C++", "Go", "Rust"]
WORKFLOW_OPTIONS = ["Debug Only", "Compile Only", "Full Pipeline"]
TEMP_DIR = "temp_projects"

# Mock configuration constants for simulation speed
MOCK_LATENCY = 0.5
```

### === utils.py ===
```python
# utils.py
import os
import shutil
import zipfile
import tarfile
import pathlib
from pathlib import Path
from typing import Optional, Tuple

TEMP_DIR = "temp_projects"
Path(TEMP_DIR).mkdir(exist_ok=True)

def create_temp_dir(uploaded_path: Path) -> Path:
    """Creates a unique temporary directory for the project."""
    # Use a sanitized version of the uploaded file name
    temp_name = uploaded_path.stem
    if temp_name.endswith('.tar'):
        temp_name = Path(temp_name).stem # Handle double suffixes like .tar.gz
        
    temp_path = Path(TEMP_DIR) / temp_name
    
    # Ensure a fresh directory
    if temp_path.exists():
        shutil.rmtree(temp_path)
    temp_path.mkdir(parents=True, exist_ok=True)
    return temp_path

def extract_files(uploaded_files: list[str]) -> Tuple[Optional[Path], str]:
    """Extracts uploaded files (zips/tars) into a single temp directory."""
    if not uploaded_files:
        return None, "Error: No files uploaded."
    
    # Assuming only the first file is the main project archive
    uploaded_path = Path(uploaded_files[0])
    
    # 1. Create target directory
    target_dir = create_temp_dir(uploaded_path)
    
    # 2. Extract archive
    if uploaded_path.suffix in ['.zip']:
        with zipfile.ZipFile(uploaded_path, 'r') as zip_ref:
            zip_ref.extractall(target_dir)
    elif uploaded_path.suffix in ['.gz', '.tgz'] and uploaded_path.stem.endswith('.tar'):
        with tarfile.open(uploaded_path, 'r:gz') as tar_ref:
            tar_ref.extractall(target_dir)
    else:
        return None, f"Error: Unsupported file type: {uploaded_path.suffix}"

    # 3. Analyze contents and build a file tree string
    file_tree_str = generate_file_tree(target_dir)
    return target_dir, file_tree_str

def generate_file_tree(root_dir: Path, max_depth=3) -> str:
    """Generates a text representation of the project file tree."""
    tree = [f"📦 {root_dir.name}/"]
    
    for root, dirs, files in os.walk(root_dir):
        # Calculate depth relative to the root_dir
        try:
            depth = len(pathlib.Path(root).relative_to(root_dir).parts)
        except ValueError:
            depth = 0
            
        if depth >= max_depth:
            continue
        
        indent = '    ' * depth
        
        # Add directories
        for d in dirs:
            if not d.startswith('.'):
                tree.append(f"{indent}├── {d}/")

        # Add files
        for f in files:
            if not f.startswith('.'):
                tree.append(f"{indent}├── {f}")
            
    return "\n".join(tree)

def create_fixed_zip(project_path: Path, fixes_applied: str) -> Optional[str]:
    """Simulates applying fixes and zipping the fixed project."""
    if not project_path or not project_path.exists():
        return None
    
    # Simulate writing a log/fix manifest
    manifest_path = project_path / "AI_FIX_MANIFEST.txt"
    with open(manifest_path, 'w') as f:
        f.write(f"--- AI Fixes Applied ---\n\n{fixes_applied}")
    
    output_zip_path = Path(TEMP_DIR) / f"fixed_{project_path.name}.zip"
    
    with zipfile.ZipFile(output_zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        for root, _, files in os.walk(project_path):
            for file in files:
                full_path = Path(root) / file
                # Write file relative to the original directory
                zipf.write(full_path, full_path.relative_to(project_path))
                
    return output_zip_path.as_posix()

def cleanup_project(project_path: Optional[Path]):
    """Removes the temporary project directory."""
    if project_path and project_path.exists() and project_path.parent.name == TEMP_DIR:
        shutil.rmtree(project_path)
```

### === models.py ===
```python
# models.py
import asyncio
from pathlib import Path
from typing import AsyncGenerator, List, Dict, Any, Tuple
import random
import anyio

# Import configuration and helpers
from config import MOCK_LATENCY
from utils import create_fixed_zip

# Simulated project data and analysis structure
MOCK_ANALYSIS_DATA = {
    "Python": {
        "issues": [
            ("Syntax Error (Critical)", "Missing colon in `if` statement.", "app.py:15"),
            ("Dependency Issue", "Package 'numpy' is imported but not in requirements.txt.", "requirements.txt"),
            ("Code Quality (Warning)", "Function 'calculate_metrics' is too long (45 lines).", "metrics.py:80"),
        ],
        "report_html": "<h2>Python Build/Test Report</h2><p>Compilation simulated successful. Static analysis found 3 issues.</p><ul><li><span style='color:red;'>Failed Test:</span> Test_Login failed due to missing environment variable.</li><li><span style='color:green;'>Success:</span> 80% Unit tests passed.</li></ul>",
    },
    "Java": {
        "issues": [
            ("Compilation Error (Critical)", "Class 'Main' not found in source files.", "src/Main.java"),
            ("Config Error", "Maven POM file has conflicting dependency versions for 'log4j'.", "pom.xml"),
        ],
        "report_html": "<h2>Java Build Report</h2><p>Build failed after 15s. Check error logs for details:</p><pre style='color: red;'>[ERROR] Failed to execute goal org.apache.maven.plugins:maven-compiler-plugin:3.8.1:compile (default-compile) on project my-app: Compilation failure</pre>",
    },
}

async def analyze_project(
    project_path: Path,
    description: str,
    language: str,
    deep_analysis: bool
) -> AsyncGenerator[Tuple[str, List[Dict[str, str]]], None]:
    """Simulates AI analysis and yields streamed results."""
    
    initial_message = (
        f"🤖 **Stage 1: Initial Analysis** (Language: {language}, Deep: {deep_analysis})\n"
        f"Project Goal: {description}\n\n"
    )
    yield initial_message, []

    await asyncio.sleep(MOCK_LATENCY)
    
    updates = [
        "Analyzing project architecture (AST)...",
        "Running static checks for syntax and logical errors...",
        "Resolving dependency conflicts and configuration files...",
    ]
    
    full_report = initial_message
    
    # Stream analysis results
    for update in updates:
        full_report += f"✅ {update}\n"
        yield full_report, []
        await asyncio.sleep(MOCK_LATENCY * 2)

    # Final detailed findings (simulated based on language)
    analysis_data = MOCK_ANALYSIS_DATA.get(language, MOCK_ANALYSIS_DATA["Python"])
    
    full_report += "\n\n--- Detailed Findings ---\n"
    chat_history_context = []
    
    for i, (type, desc, loc) in enumerate(analysis_data["issues"]):
        full_report += f"[{type} @ {loc}]: {desc}\n"
        chat_history_context.append({
            "id": i + 1,
            "type": type,
            "description": desc,
            "location": loc,
            "fix_suggestion": f"AI suggested fix: Replace offending line with correct syntax or add missing dependency entry. Detail: {desc}",
        })
        yield full_report, chat_history_context
        await asyncio.sleep(MOCK_LATENCY * 1.5)

    full_report += "\n\nAnalysis Complete. You can now use the Debugging Assistant chat, or continue to Compilation."
    yield full_report, chat_history_context

async def execute_workflow(
    project_path: Path,
    workflow_type: str,
    language: str,
    analysis_context: List[Dict[str, str]]
) -> AsyncGenerator[Tuple[str, Optional[str], Optional[str], Optional[List[Tuple[str, str]]]], None]:
    """
    Simulates the compilation and fix application workflow.
    Yields: (log_update, fixed_zip_path, html_report, code_diff_data)
    """
    log = f"\n\n🤖 **Stage 2: Workflow Execution: {workflow_type}**\n\n"
    yield log, None, None, None
    await asyncio.sleep(MOCK_LATENCY)
    
    fixes_applied = ""
    fixed_zip_path = None
    html_report = None
    code_diff_data = None
    
    if workflow_type in ["Compile Only", "Full Pipeline"]:
        
        # 1. Simulate Fix Application
        if analysis_context and workflow_type == "Full Pipeline":
            log += f"Attempting to apply {len(analysis_context)} AI-generated fixes...\n"
            for issue in analysis_context:
                log += f"  - Fixing Issue #{issue['id']} ({issue['type']})... \n"
                fixes_applied += f"Issue {issue['id']} ({issue['type']}): {issue['fix_suggestion']}\n"
                await asyncio.sleep(MOCK_LATENCY * random.uniform(0.5, 1.5))
            log += "All simulated fixes applied successfully.\n\n"
        
            # Generate the fixed zip file (blocking operation run in thread)
            fixed_zip_path = await anyio.to_thread.run_sync(
                create_fixed_zip, project_path, fixes_applied
            )
            log += f"✅ Fixed artifact generated: {Path(fixed_zip_path).name}\n"
            
            # Generate mock code diff visualization data
            code_diff_data = [
                ("https://picsum.photos/200/200?blur=5", "File 1 Fix Diff"),
                ("https://picsum.photos/200/200?grayscale", "File 2 Config Change"),
            ]
            
            yield log, fixed_zip_path, None, code_diff_data
        
        # 2. Simulate Compilation
        log += "Starting simulated containerized build...\n"
        yield log, fixed_zip_path, None, code_diff_data
        await asyncio.sleep(MOCK_LATENCY * 6) # Simulate long compilation
        
        analysis_data = MOCK_ANALYSIS_DATA.get(language, MOCK_ANALYSIS_DATA["Python"])
        html_report = analysis_data["report_html"]
        
        if "Failed" in html_report:
            log += "❌ Build FAILED. Check the Compilation Report tab.\n"
        else:
            log += "✅ Build SUCCEEDED. Running mock post-compilation tests...\n"
            await asyncio.sleep(MOCK_LATENCY * 2)
            log += "Tests completed. Check the Compilation Report tab for details.\n"
            
        # Final yield for compilation status
        yield log, fixed_zip_path, html_report, code_diff_data
            
    else: # Debug Only
        log += "Workflow finished in Debug Only mode. No compilation attempted."
        yield log, None, None, None
        
    return

async def interactive_chat_response(
    message: str, 
    history: List[Tuple[str, str]], 
    analysis_context: List[Dict[str, Any]]
) -> AsyncGenerator[List[Tuple[str, str]], None]:
    """Simulates an interactive debugging chat based on analysis context."""
    
    history.append((message, ""))
    
    # Simple logic to simulate contextual response
    if not analysis_context:
        response_text = "Analysis context is empty. Please run the AI Pipeline first."
    elif "issue" in message.lower() or "fix" in message.lower() or "#1" in message:
        issue = analysis_context[0]
        response_text = (
            f"Regarding Issue #{issue['id']} ({issue['type']} at {issue['location']}): "
            f"The root cause is '{issue['description']}'. "
            f"Suggested resolution: '{issue['fix_suggestion']}'"
        )
    elif "report" in message.lower() or "compilation" in message.lower():
        response_text = "The latest mock compilation report suggests checking logs for 'Compilation failure' errors if the build failed."
    else:
        response_text = "I am the AI Debugging Assistant. Please ask about specific issue numbers, fixes, or the overall report."
        
    # Stream response
    full_response = ""
    for char in response_text:
        full_response += char
        history[-1] = (message, full_response)
        yield history
        await asyncio.sleep(0.01)
```

### === app.py ===
```python
# app.py
import gradio as gr
import os
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple
import asyncio
import anyio

# Import modules
from config import SUPPORTED_LANGUAGES, WORKFLOW_OPTIONS
from utils import extract_files, cleanup_project
from models import analyze_project, execute_workflow

def welcome_message():
    """Initial setup and header text."""
    header = """
    # 🧠 AI Debugging & Compilation Strategy
    Welcome to the AI-Powered Debugging System. Upload your zipped project, describe the context, and let the AI analyze, fix, and compile your code.
    <p style='text-align: center;'>Built with <a href='https://huggingface.co/spaces/akhaliq/anycoder' target='_blank'>anycoder</a></p>
    """
    return gr.Markdown(header, container=False)

async def handle_upload_and_analysis(
    uploaded_files: list[str], 
    description: str,
    language: str,
    deep_analysis: bool,
    workflow: str,
    project_path_state: Optional[Path]
):
    """Handles file extraction and kicks off the AI analysis pipeline."""
    
    # 1. Cleanup previous project if exists
    await anyio.to_thread.run_sync(cleanup_project, project_path_state)
    
    # Resetting outputs initially
    yield (
        None, # project_path_state reset
        [],   # analysis_context_state reset
        "Starting file upload and extraction...", # analysis_results update
        gr.File(visible=False), 
        gr.HTML(visible=False),
        gr.Gallery(visible=False),
        gr.Textbox(visible=False),
        gr.Chatbot(value=[], visible=False)
    )

    # 2. Extract files (blocking operation)
    project_path, file_tree_str = await anyio.to_thread.run_sync(extract_files, uploaded_files)
    
    if not project_path:
        raise gr.Error(file_tree_str) 

    # Initial output update to show file structure
    current_analysis_text = f"Project Extracted Successfully.\n\nFile Tree:\n{file_tree_str}\n\n"
    yield (
        project_path, 
        [], 
        current_analysis_text
    )

    # 3. Start AI Analysis (streaming)
    analysis_generator = analyze_project(project_path, description, language, deep_analysis)
    last_context = []
    
    async for text_update, context in analysis_generator:
        current_analysis_text = text_update
        last_context = context
        yield (
            gr.State(project_path), 
            gr.State(last_context), 
            current_analysis_text,
            gr.File(visible=False), gr.HTML(visible=False), gr.Gallery(visible=False), # Reset downloads/reports
            gr.Textbox(visible=True), 
            gr.Chatbot(visible=True)
        )
        
    # 4. Start Compilation/Workflow (streaming continuation)
    workflow_generator = execute_workflow(project_path, workflow, language, last_context)
    
    fixed_zip_path = None
    html_report = None
    code_diff_data = None
    
    async for log_update, zip_path, report, diff_data in workflow_generator:
        # Append workflow log to analysis output
        new_analysis_text = current_analysis_text + log_update
        current_analysis_text = new_analysis_text
        
        # Capture final results
        fixed_zip_path = zip_path or fixed_zip_path
        html_report = report or html_report
        code_diff_data = diff_data or code_diff_data
        
        # Yield updates
        yield (
            gr.State(project_path),
            gr.State(last_context),
            new_analysis_text,
            gr.File(value=fixed_zip_path, visible=bool(fixed_zip_path)), 
            gr.HTML(value=html_report, visible=bool(html_report)),
            gr.Gallery(value=code_diff_data, visible=bool(code_diff_data)),
            gr.Textbox(visible=True), 
            gr.Chatbot(visible=True)
        )
        
    gr.Info("Processing pipeline completed.")

# Use the async chat handler from models.py directly
from models import interactive_chat_response

async def handle_chat_input(
    message: str,
    chat_history: List[Tuple[str, str]],
    analysis_context: List[Dict[str, Any]],
):
    """Handles user input in the interactive debugging assistant."""
    
    # Stream the chat response using the generator from models.py
    chat_generator = interactive_chat_response(message, chat_history, analysis_context)
    
    async for new_history in chat_generator:
        yield "", new_history
        
    # Return the final empty text box and updated history
    yield "", new_history


with gr.Blocks(title="AI Debugging & Compilation", fill_height=True) as demo:
    
    # --- State Management ---
    project_path_state = gr.State(value=None) 
    analysis_context_state = gr.State(value=[]) 
    
    welcome_message()

    with gr.Row(equal_height=True):
        
        # --- INPUT COLUMN ---
        with gr.Column(scale=1, min_width=300):
            gr.Markdown("### Project Setup")
            
            project_files = gr.File(
                label="Upload Project Archive (.zip, .tar.gz)", 
                file_types=[".zip", ".tar.gz", ".tgz"], 
                file_count="single"
            )
            
            description = gr.Textbox(
                label="Project Description / Goal", 
                lines=3, 
                placeholder="e.g., 'Trying to compile this Java Maven project. It fails with a NullPointerException during build.'"
            )
            
            language = gr.Dropdown(
                label="Primary Language", 
                choices=SUPPORTED_LANGUAGES, 
                value="Python"
            )
            
            with gr.Accordion("Advanced Options", open=False):
                deep_analysis = gr.Checkbox(label="Enable Deep Analysis (Slower)", value=False)
                workflow = gr.Radio(
                    label="Workflow", 
                    choices=WORKFLOW_OPTIONS, 
                    value="Full Pipeline",
                    info="Choose between static analysis (Debug Only), just compiling (Compile Only), or both (Full Pipeline)."
                )

            start_btn = gr.Button("🚀 Start AI Pipeline", variant="primary")
            cleanup_btn = gr.Button("🧹 Cleanup Project & Reset", variant="secondary")


        # --- OUTPUT COLUMN ---
        with gr.Column(scale=2, min_width=600):
            
            gr.Markdown("### Analysis Results & Workflow Log")
            
            analysis_results = gr.Textbox(
                label="Analysis Results (Streaming)", 
                lines=15, 
                max_lines=30,
                interactive=False, 
                autoscroll=True
            )
            
            with gr.Tabs():
                
                with gr.TabItem("Compilation Report"):
                    compilation_report_html = gr.HTML(
                        label="Detailed Report", 
                        visible=False
                    )

                with gr.TabItem("Code Diffs"):
                    code_diff_gallery = gr.Gallery(
                        label="Code Fix Visualizations", 
                        columns=2, 
                        object_fit="contain",
                        visible=False,
                        preview=True
                    )
                    
                with gr.TabItem("Artifacts"):
                    fixed_project_download = gr.File(
                        label="Fixed Project Download",
                        file_count="single",
                        visible=False,
                        type="filepath",
                        interactive=False,
                        height=100
                    )
            
            
            gr.Markdown("### Interactive Debugging Assistant")
            
            debugging_chatbot = gr.Chatbot(
                label="Ask the AI about the issues found in the analysis.", 
                height=300,
                type="messages",
                visible=False
            )
            
            chat_input = gr.Textbox(
                label="Message AI Assistant", 
                placeholder="Ask about Issue #1, or 'Why did the compilation fail?'",
                visible=False
            )
            

    # --- Event Handling ---

    start_btn.click(
        fn=handle_upload_and_analysis,
        inputs=[
            project_files, description, language, deep_analysis, workflow, project_path_state
        ],
        outputs=[
            project_path_state, 
            analysis_context_state, 
            analysis_results, 
            fixed_project_download, 
            compilation_report_html, 
            code_diff_gallery,
            chat_input,
            debugging_chatbot
        ]
    )
    
    chat_input.submit(
        fn=handle_chat_input,
        inputs=[chat_input, debugging_chatbot, analysis_context_state],
        outputs=[chat_input, debugging_chatbot]
    )

    cleanup_btn.click(
        fn=lambda p: (
            asyncio.run(anyio.to_thread.run_sync(cleanup_project, p)), 
            None,
            [],
            "Project cleaned up. Ready for new upload.",
            gr.File(visible=False, value=None),
            gr.HTML(visible=False, value=""),
            gr.Gallery(visible=False, value=[]),
            gr.Textbox(visible=False),
            gr.Chatbot(value=[], visible=False)
        ),
        inputs=[project_path_state],
        outputs=[
            project_path_state, 
            analysis_context_state, 
            analysis_results, 
            fixed_project_download, 
            compilation_report_html, 
            code_diff_gallery,
            chat_input,
            debugging_chatbot
        ]
    )

demo.queue()
if __name__ == "__main__":
    demo.launch()
```

### === requirements.txt ===
```
gradio>=4.0
numpy
Pillow
anyio
```