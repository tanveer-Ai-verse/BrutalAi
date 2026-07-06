"""
BrutalAI — AI-Powered Code Intelligence Platform
==================================================
A production-ready Streamlit SaaS application for automated code review,
security scanning, quality auditing, and AI-assisted development —
powered by Groq (via LangChain) for low-latency inference.

Single-file, modular architecture. Sections:
  1. Config & Theme          5. Auth / User Management    9. Sidebar
  2. Data Models             6. Session State             10. Page: Analyzer
  3. Security Scanner        7. Chart Helpers              11. Page: Dashboard
  4. Code Analyzer           8. PDF Report Engine          12. Page: Project Audit
                                                             13. Router

Deploy on Streamlit Community Cloud. Requires a GROQ_API_KEY in
st.secrets (see README.md).
"""

# =============================================================================
# 1. IMPORTS
# =============================================================================
import os
import re
import time
import hashlib
import secrets as pysecrets
import tempfile
import zipfile
import shutil
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional, Tuple

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import chardet
from git import Repo
from fpdf import FPDF

from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage, AIMessage


# =============================================================================
# 2. BRANDING, THEME & GLOBAL CONSTANTS
# =============================================================================
APP_NAME = "BrutalAI"
APP_TAGLINE = "Brutally honest code reviews, security scans, and audits — powered by AI."
APP_ICON = "🔥"

# ── "Twilight" palette — every color below is derived from the two brand
# anchors (#564A96 twilight purple, #B75F67 twilight rose) so buttons,
# headers, backgrounds and accents all read as one cohesive system.
THEME = {
    "bg":            "#0F0C1A",   # page background — near-black indigo
    "surface":       "#1B1730",   # card / panel background
    "surface_alt":   "#241F3D",   # hover / alternate surface
    "border":        "#33294F",   # hairline borders
    "purple":        "#564A96",   # brand primary  (given)
    "purple_light":  "#8B7FC7",   # tint — hovers, glows, "low" severity
    "purple_dark":   "#332B54",   # shade — subtle fills
    "rose":          "#B75F67",   # brand secondary (given)
    "rose_light":    "#D98A91",   # tint — hovers, glows
    "gold":          "#E0A458",   # medium-severity / warm accent
    "critical":      "#D6495A",   # critical severity (rose family, brighter)
    "text":          "#EDEAF7",   # primary text
    "text_muted":    "#9C93B8",   # secondary text
    "success":       "#8FBF9F",   # sparse use — success confirmations only
}

GROQ_MODEL_OPTIONS = [
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "qwen/qwen3.6-27b",
    "Custom model ID…",
]
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
GROQ_MODELS_DOCS_URL = "https://console.groq.com/docs/models"

# ── Defined standards used by the Project Audit scoring engine. Weights sum
# to 1.0. Thresholds are intentionally simple / explainable — tune freely.
BRUTAL_STANDARDS = {
    "Security": {
        "weight": 0.35,
        "description": "Fewer & less severe findings per 1,000 lines of code.",
    },
    "Documentation": {
        "weight": 0.20,
        "description": "Comment coverage within a healthy 10–30% band.",
    },
    "Complexity": {
        "weight": 0.25,
        "description": "Lower average cyclomatic complexity per file.",
    },
    "Structure": {
        "weight": 0.20,
        "description": "Reasonable file size and function density (modularity).",
    },
}

GRADE_BANDS = [
    (90, "A+", "🏆 Elite"),
    (80, "A", "✅ Excellent"),
    (70, "B", "👍 Solid"),
    (60, "C", "⚠️ Needs Improvement"),
    (50, "D", "🔧 Weak"),
    (0,  "F", "🚨 Critical"),
]

DEFAULT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".css", ".scss",
    ".java", ".c", ".cpp", ".h", ".hpp", ".go", ".rs", ".php",
    ".rb", ".swift", ".kt", ".sql", ".sh", ".bash", ".ps1",
    ".pl", ".lua", ".r", ".scala", ".clj", ".elm", ".ex", ".exs",
}
DEFAULT_EXCLUDE_DIRS = {
    "node_modules", ".git", "__pycache__", "dist", "build",
    ".venv", "env", "venv", "target", "out", "bin", "obj",
    "lib", "libs", "vendor", ".idea", ".vscode",
}
DEFAULT_MAX_FILE_SIZE = 500 * 1024  # 500 KB
RELEVANCE_KEYWORDS = ["main", "app", "index", "server", "controller", "model", "view", "component"]


def hex_to_rgb(hex_color: str) -> Tuple[int, int, int]:
    """Convert '#RRGGBB' to an (r, g, b) int tuple for fpdf2 / Plotly."""
    h = hex_color.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


# =============================================================================
# PAGE CONFIG (must run before any other Streamlit call)
# =============================================================================
st.set_page_config(
    page_title=APP_NAME,
    page_icon=APP_ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)


def inject_css() -> None:
    """Inject the Twilight theme. Centralized so the whole app stays cohesive."""
    t = THEME
    st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {{
    --bg: {t['bg']}; --surface: {t['surface']}; --surface-alt: {t['surface_alt']};
    --border: {t['border']}; --purple: {t['purple']}; --purple-light: {t['purple_light']};
    --purple-dark: {t['purple_dark']}; --rose: {t['rose']}; --rose-light: {t['rose_light']};
    --gold: {t['gold']}; --critical: {t['critical']}; --text: {t['text']};
    --text-muted: {t['text_muted']}; --success: {t['success']};
}}

html, body, [class*="css"] {{
    font-family: 'Sora', sans-serif;
    background: var(--bg);
    color: var(--text);
}}
.main {{ background: var(--bg); }}
.stApp {{
    background: radial-gradient(ellipse 90% 60% at 50% -10%, rgba(86,74,150,0.35) 0%, transparent 60%), var(--bg);
}}
h1, h2, h3 {{ font-family: 'Sora', sans-serif; font-weight: 700; color: var(--text); }}
code, .stCode, .stCodeBlock, pre {{ font-family: 'JetBrains Mono', monospace !important; }}

/* ── Hero / brand header ─────────────────────────────────────────────── */
.brutal-hero {{
    background: linear-gradient(135deg, var(--purple) 0%, #2E2755 55%, var(--bg) 100%);
    border: 1px solid var(--border);
    border-radius: 20px;
    padding: 36px 40px;
    margin-bottom: 22px;
    box-shadow: 0 8px 40px -12px rgba(183,95,103,0.35);
    position: relative;
    overflow: hidden;
}}
.brutal-hero::after {{
    content: ""; position: absolute; top: -60px; right: -60px; width: 220px; height: 220px;
    background: radial-gradient(circle, var(--rose) 0%, transparent 70%); opacity: 0.35;
}}
.brutal-hero h1 {{ font-size: 2.4rem; margin: 0 0 6px 0; color: #fff; letter-spacing: -0.5px; }}
.brutal-hero p {{ color: #D8D2EE; font-size: 1.02rem; margin: 0; max-width: 640px; }}

/* ── Cards ────────────────────────────────────────────────────────────── */
.metric-card, .score-card, .audit-card {{
    background: linear-gradient(155deg, var(--surface), var(--surface-alt));
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 18px 20px;
    text-align: center;
    margin: 6px 0;
    transition: transform 0.15s, border-color 0.15s;
}}
.metric-card:hover, .score-card:hover {{ transform: translateY(-2px); border-color: var(--rose); }}
.metric-num {{ font-size: 2.4rem; font-weight: 800; line-height: 1; color: var(--rose-light); }}
.metric-lbl {{ color: var(--text-muted); font-size: 0.75rem; margin-top: 6px; text-transform: uppercase; letter-spacing: 1.2px; }}
.score-num {{ font-size: 2.8rem; font-weight: 800; line-height: 1; }}
.score-lbl {{ color: var(--text-muted); font-size: 0.75rem; margin-top: 6px; text-transform: uppercase; letter-spacing: 1.2px; }}

.sec-header {{
    font-size: 1.2rem; font-weight: 700; color: var(--text);
    margin: 26px 0 12px; padding-bottom: 8px; padding-left: 10px;
    border-bottom: 1px solid var(--border);
    border-left: 3px solid var(--rose);
}}

.tag {{
    display: inline-block; background: var(--purple-dark); color: var(--purple-light);
    border: 1px solid var(--purple); padding: 4px 12px; border-radius: 20px;
    font-size: 0.76rem; margin: 3px; font-family: 'JetBrains Mono', monospace;
}}

.finding-card {{
    background: var(--surface); border-left: 3px solid; padding: 12px 16px;
    margin: 8px 0; border-radius: 0 10px 10px 0; font-size: 0.87rem;
    font-family: 'JetBrains Mono', monospace;
}}
.crit {{ border-color: var(--critical); }}
.high {{ border-color: var(--rose); }}
.med  {{ border-color: var(--gold); }}
.low  {{ border-color: var(--purple-light); }}

/* ── Buttons & inputs ─────────────────────────────────────────────────── */
.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button,
[data-testid="stBaseButton-secondary"], [data-testid="stBaseButton-primary"] {{
    background: linear-gradient(135deg, var(--purple), var(--rose));
    color: #fff; font-weight: 700; border: none; border-radius: 10px;
    padding: 0.6rem 1.6rem; font-family: 'Sora', sans-serif; transition: all 0.15s;
    box-shadow: 0 2px 12px -4px rgba(183,95,103,0.5);
}}
.stButton > button:hover, .stDownloadButton > button:hover, .stFormSubmitButton > button:hover {{
    transform: translateY(-1px); box-shadow: 0 6px 20px -4px rgba(183,95,103,0.7); filter: brightness(1.08);
}}
.stTextInput input, .stTextArea textarea, .stNumberInput input {{
    background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px;
}}
.stSelectbox div[data-baseweb="select"] > div {{ background: var(--surface); border-color: var(--border); }}
.stTabs [data-baseweb="tab"] {{ font-family: 'Sora', sans-serif; font-weight: 600; color: var(--text-muted); }}
.stTabs [data-baseweb="tab"][aria-selected="true"] {{ color: var(--rose-light); border-bottom-color: var(--rose); }}
.stRadio label, .stCheckbox label {{ color: var(--text); }}
section[data-testid="stSidebar"] {{ background: linear-gradient(180deg, var(--surface), var(--bg)); border-right: 1px solid var(--border); }}

/* ── Chat ─────────────────────────────────────────────────────────────── */
.chat-user {{ background: var(--purple-dark); border-radius: 14px 14px 4px 14px; padding: 10px 16px; margin: 6px 0; text-align: right; border: 1px solid var(--purple); }}
.chat-ai   {{ background: var(--surface); border-radius: 14px 14px 14px 4px; padding: 10px 16px; margin: 6px 0; border: 1px solid var(--border); }}

.file-row {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; margin: 4px 0; font-size: 0.85rem; font-family: 'JetBrains Mono', monospace; }}

/* ── Auth & Dashboard extras ──────────────────────────────────────────── */
.brutal-badge {{
    display: inline-flex; align-items: center; gap: 6px; font-weight: 700;
    padding: 6px 16px; border-radius: 30px; font-size: 0.95rem;
    background: linear-gradient(135deg, var(--purple), var(--rose)); color: #fff;
}}
.leaderboard-row {{ display: flex; justify-content: space-between; align-items: center; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px 18px; margin: 6px 0; }}
.leaderboard-rank {{ font-family: 'JetBrains Mono', monospace; font-weight: 700; color: var(--rose-light); width: 34px; }}
hr {{ border-color: var(--border); }}
</style>
""", unsafe_allow_html=True)


inject_css()


# =============================================================================
# 3. DATA MODELS
# =============================================================================
@dataclass
class FileInfo:
    path: str
    extension: str
    size: int
    lines: int
    non_blank_lines: int
    comment_lines: int
    function_count: int
    class_count: int
    content_preview: str
    complexity_score: int = 0


@dataclass
class ProjectMetrics:
    total_files: int
    total_lines: int
    total_non_blank: int
    total_comment_lines: int
    total_functions: int
    total_classes: int
    languages: Dict[str, int]
    file_breakdown: List[Dict]
    avg_complexity: float = 0.0


# =============================================================================
# 4. SECURITY SCANNER
# =============================================================================
class SecurityScanner:
    PATTERNS = {
        "Hardcoded Secret": re.compile(
            r"(?i)(password|passwd|pwd|secret|token|api_key|apikey|private_key)\s*[:=]\s*['\"]?[0-9a-zA-Z_\-]{8,}['\"]?"
        ),
        "SQL Injection Risk": re.compile(r"(?i)(execute|exec|query)\s*\(.*?\+.*?\)"),
        "Command Injection": re.compile(r"(?i)(eval|exec|system|popen|subprocess\.call|os\.system)\s*\("),
        "Insecure Deserialization": re.compile(r"(?i)(pickle\.loads|yaml\.load\(|eval\()"),
        "Weak Crypto": re.compile(r"(?i)(md5|sha1|des|rc4)\s*\("),
        "Open Redirect": re.compile(r"(?i)(redirect|location)\s*=\s*.*?(request|input|param)"),
        "Path Traversal": re.compile(r"(?i)(open|read|write).*?(\.\./|\.\.\\)"),
        "Debug Code Left": re.compile(r"(?i)(console\.log|print\(|debugger;|breakpoint\()"),
    }
    SEVERITY = {
        "Hardcoded Secret": "CRITICAL",
        "SQL Injection Risk": "HIGH",
        "Command Injection": "HIGH",
        "Insecure Deserialization": "HIGH",
        "Weak Crypto": "MEDIUM",
        "Open Redirect": "MEDIUM",
        "Path Traversal": "MEDIUM",
        "Debug Code Left": "LOW",
    }
    SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2}

    @classmethod
    def scan(cls, content: str) -> List[Dict]:
        findings = []
        for name, pattern in cls.PATTERNS.items():
            for match in pattern.finditer(content):
                findings.append({
                    "type": name,
                    "severity": cls.SEVERITY.get(name, "LOW"),
                    "match": match.group(0)[:80],
                    "line": content.count("\n", 0, match.start()) + 1,
                })
        return findings


# =============================================================================
# 5. CODE ANALYZER
# =============================================================================
class CodeAnalyzer:
    def __init__(self, root_path: str, extensions: Optional[set] = None,
                 exclude_dirs: Optional[set] = None, max_file_size: int = DEFAULT_MAX_FILE_SIZE,
                 max_files: int = 20, max_chars_per_file: int = 2500,
                 relevance_sort: bool = True):
        self.root_path = root_path
        self.extensions = extensions or DEFAULT_EXTENSIONS
        self.exclude_dirs = exclude_dirs or DEFAULT_EXCLUDE_DIRS
        self.max_file_size = max_file_size
        self.max_files = max_files
        self.max_chars_per_file = max_chars_per_file
        self.relevance_sort = relevance_sort

    def _is_excluded(self, path: Path) -> bool:
        return any(part in self.exclude_dirs for part in path.parts)

    def _count_lines(self, content: str) -> Tuple[int, int, int]:
        lines = content.splitlines()
        total = len(lines)
        non_blank = sum(1 for l in lines if l.strip())
        comment_lines = 0
        in_multiline = False
        for line in lines:
            stripped = line.strip()
            if in_multiline:
                comment_lines += 1
                if "*/" in line or "-->" in line:
                    in_multiline = False
                continue
            if stripped.startswith(("#", "//")):
                comment_lines += 1
            elif stripped.startswith(("/*", "<!--")):
                comment_lines += 1
                in_multiline = True
        return total, non_blank, comment_lines

    def _count_functions_classes(self, content: str, ext: str) -> Tuple[int, int]:
        patterns = {
            ".py": (r"^\s*def\s+\w+\s*\(", r"^\s*class\s+\w+"),
            ".js": (r"^\s*function\s+\w+\s*\(", r"^\s*class\s+\w+"),
            ".ts": (r"^\s*function\s+\w+\s*\(", r"^\s*class\s+\w+"),
            ".java": (r"^\s*(?:public|private|protected)?\s+\w+\s+\w+\s*\(", r"^\s*(?:public|private|protected)?\s+class\s+\w+"),
        }
        func_p, class_p = patterns.get(ext, (r"^\s*(?:def|function|func)\s+\w+", r"^\s*(?:class|struct|interface)\s+\w+"))
        func_count = len(re.findall(func_p, content, re.MULTILINE))
        class_count = len(re.findall(class_p, content, re.MULTILINE))
        return func_count, class_count

    def _cyclomatic_complexity(self, content: str) -> int:
        keywords = ["if ", "elif ", "else:", "for ", "while ", "except", "case ", "&&", "||", " and ", " or "]
        score = 1
        for kw in keywords:
            score += content.count(kw)
        return min(score, 100)

    def _relevance_score(self, filepath: Path) -> int:
        stem = filepath.stem.lower()
        score = 0
        for kw in RELEVANCE_KEYWORDS:
            if kw in stem:
                score += 10
        if stem in RELEVANCE_KEYWORDS:
            score += 20
        score -= len(filepath.parts) * 2
        return max(0, score)

    def collect_files(self) -> List[FileInfo]:
        files = []
        for root, dirs, filenames in os.walk(self.root_path):
            dirs[:] = [d for d in dirs if d not in self.exclude_dirs]
            for fname in filenames:
                filepath = Path(root) / fname
                if self._is_excluded(filepath):
                    continue
                ext = filepath.suffix.lower()
                if ext not in self.extensions:
                    continue
                try:
                    if filepath.stat().st_size > self.max_file_size:
                        continue
                    raw = filepath.read_bytes()
                    encoding = chardet.detect(raw)["encoding"] or "utf-8"
                    content = raw.decode(encoding, errors="replace")
                except Exception:
                    continue

                t_lines, nb_lines, c_lines = self._count_lines(content)
                f_count, cls_count = self._count_functions_classes(content, ext)
                complexity = self._cyclomatic_complexity(content)

                files.append(FileInfo(
                    path=str(filepath.relative_to(self.root_path)),
                    extension=ext,
                    size=filepath.stat().st_size,
                    lines=t_lines,
                    non_blank_lines=nb_lines,
                    comment_lines=c_lines,
                    function_count=f_count,
                    class_count=cls_count,
                    content_preview=content[:self.max_chars_per_file],
                    complexity_score=complexity,
                ))
        if self.relevance_sort:
            files.sort(key=lambda f: self._relevance_score(Path(self.root_path) / f.path), reverse=True)
        return files[:self.max_files]

    def compute_metrics(self, files: List[FileInfo]) -> ProjectMetrics:
        total_files = len(files)
        if total_files == 0:
            return ProjectMetrics(0, 0, 0, 0, 0, 0, {}, [], 0.0)

        langs: Dict[str, int] = {}
        for f in files:
            ext = f.extension[1:] if f.extension else "unknown"
            langs[ext] = langs.get(ext, 0) + 1

        return ProjectMetrics(
            total_files=total_files,
            total_lines=sum(f.lines for f in files),
            total_non_blank=sum(f.non_blank_lines for f in files),
            total_comment_lines=sum(f.comment_lines for f in files),
            total_functions=sum(f.function_count for f in files),
            total_classes=sum(f.class_count for f in files),
            languages=langs,
            file_breakdown=[asdict(f) for f in files],
            avg_complexity=round(sum(f.complexity_score for f in files) / total_files, 1),
        )

    def get_code_for_ai(self, files: List[FileInfo]) -> str:
        combined = ""
        for f in files:
            combined += f"\n\n--- FILE: {f.path} ---\n{f.content_preview}"
            if len(combined) > 35000:
                break
        return combined[:40000]


def extract_zip(file_obj) -> str:
    temp_dir = tempfile.mkdtemp(prefix="brutalai_")
    zip_path = os.path.join(temp_dir, "upload.zip")
    with open(zip_path, "wb") as f:
        f.write(file_obj.getbuffer())
    with zipfile.ZipFile(zip_path, "r") as z:
        z.extractall(temp_dir)
    return temp_dir


def clone_repo(url: str) -> str:
    temp_dir = tempfile.mkdtemp(prefix="brutalai_")
    Repo.clone_from(url, temp_dir, depth=1)
    return temp_dir


def cleanup_temp_dir(path: Optional[str]) -> None:
    if path and os.path.exists(path):
        shutil.rmtree(path, ignore_errors=True)


# =============================================================================
# 6. AI CLIENT  (LangChain + Groq, cached)
# =============================================================================
def get_api_key() -> Optional[str]:
    """Read GROQ_API_KEY from Streamlit secrets. Never hardcode keys in source."""
    try:
        return st.secrets["GROQ_API_KEY"]
    except Exception:
        return None


@st.cache_resource(show_spinner=False)
def get_llm(api_key: str, model: str, temperature: float = 0.3, max_tokens: int = 4096) -> ChatGroq:
    """Build (and cache) the Groq chat model client. Cached as a *resource*
    since it's a network client, not serializable data — recreating it on
    every rerun would be wasteful."""
    
    llm_params = {
        "model": model,
        "api_key": api_key, 
        "temperature": temperature,
        "max_tokens": max_tokens
    }
    
    # reasoning_effort is now a top-level param for gpt-oss models
    if "gpt-oss" in model:
        llm_params["reasoning_effort"] = "medium"
    
    return ChatGroq(**llm_params)


@st.cache_data(show_spinner=False)
def cached_completion(_llm: ChatGroq, system_prompt: str, user_prompt: str) -> str:
    """Cached single-turn completion. Identical (system, user) pairs return
    instantly without a fresh API call — saves latency *and* Groq credits."""
    response = _llm.invoke([SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)])
    return response.content.strip()


@st.cache_data(show_spinner=False)
def cached_chat_turn(_llm: ChatGroq, history: List[Dict[str, str]], message: str) -> str:
    """Cached multi-turn chat completion."""
    messages = [SystemMessage(content=(
        "You are BrutalAI's senior code assistant. Answer questions about the user's "
        "codebase clearly and precisely, referencing file names and concrete evidence "
        "from the provided context where possible."
    ))]
    for h in history:
        messages.append(HumanMessage(content=h["content"]) if h["role"] == "user" else AIMessage(content=h["content"]))
    messages.append(HumanMessage(content=message))
    response = _llm.invoke(messages)
    return response.content.strip()


class AIClient:
    """Thin, purpose-built wrapper around the cached Groq chat model."""

    def __init__(self, llm: ChatGroq):
        self.llm = llm

    def _ask(self, system_p: str, user_p: str) -> str:
        return cached_completion(self.llm, system_p, user_p)

    def analyze(self, code: str, metrics: ProjectMetrics, security: List[Dict]) -> str:
        m_sum = f"Files: {metrics.total_files}, Lines: {metrics.total_lines}, Avg Complexity: {metrics.avg_complexity}"
        s_sum = "\n".join(f"- [{f['severity']}] {f['type']} at {f['file']}:{f['line']}" for f in security[:10])
        sys_p = f"You are an elite code reviewer for {APP_NAME}. Use markdown with emojis."
        usr_p = (f"Metrics: {m_sum}\nSecurity:\n{s_sum}\nCode:\n{code}\n\n"
                 f"Provide a Brutal AI Code Review Report with a Quality Scores table "
                 f"(format each row exactly as '| Category | X/10 |').")
        return self._ask(sys_p, usr_p)

    def generate_docstring(self, code: str, lang: str) -> str:
        return self._ask(f"Expert in {lang} documentation.", f"Add comprehensive docstrings:\n{code[:8000]}")

    def generate_tests(self, code: str, lang: str) -> str:
        return self._ask(f"Senior QA engineer in {lang}.", f"Generate unit tests with edge cases:\n{code[:8000]}")

    def explain_code(self, code: str) -> str:
        return self._ask("Expert programming tutor.", f"Explain this code step-by-step:\n{code[:8000]}")

    def optimize_code(self, code: str, lang: str) -> str:
        return self._ask("Code optimization expert.", f"Optimize this {lang} code for speed/memory:\n{code[:8000]}")

    def chat(self, history: List[Dict[str, str]], message: str) -> str:
        return cached_chat_turn(self.llm, history, message)


# =============================================================================
# 7. SCORING ENGINE  (Project Audit — rank against defined standards)
# =============================================================================
def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def _score_security(metrics: ProjectMetrics, security: List[Dict]) -> float:
    if metrics.total_lines == 0:
        return 100.0
    weighted = sum(SecurityScanner.SEVERITY_WEIGHT.get(f["severity"], 2) for f in security)
    density = weighted / max(metrics.total_lines / 1000, 1.0)
    return _clamp(100 - density * 8)


def _score_documentation(metrics: ProjectMetrics) -> float:
    if metrics.total_non_blank == 0:
        return 50.0
    ratio = metrics.total_comment_lines / metrics.total_non_blank * 100
    if 10 <= ratio <= 30:
        return 100.0
    if ratio < 10:
        return _clamp(100 - (10 - ratio) * 5)
    return _clamp(100 - (ratio - 30) * 3)


def _score_complexity(metrics: ProjectMetrics) -> float:
    c = metrics.avg_complexity
    if c <= 10:
        return 100.0
    if c <= 20:
        return _clamp(100 - (c - 10) * 5)
    return _clamp(50 - (c - 20) * 2)


def _score_structure(metrics: ProjectMetrics) -> float:
    if metrics.total_files == 0:
        return 50.0
    avg_lines = metrics.total_lines / metrics.total_files
    avg_funcs = metrics.total_functions / metrics.total_files
    size_score = 100.0 if avg_lines <= 300 else _clamp(100 - (avg_lines - 300) / 8)
    density_score = 100.0 if 2 <= avg_funcs <= 20 else _clamp(100 - abs(avg_funcs - 11) * 4)
    return round((size_score + density_score) / 2, 1)


def grade_for_score(score: float) -> Tuple[str, str]:
    for threshold, letter, tier in GRADE_BANDS:
        if score >= threshold:
            return letter, tier
    return "F", "🚨 Critical"


def compute_brutal_score(metrics: ProjectMetrics, security: List[Dict]) -> Dict[str, Any]:
    """Score a project against BRUTAL_STANDARDS. Returns per-category scores,
    a weighted overall score, and a letter grade / tier."""
    categories = {
        "Security": _score_security(metrics, security),
        "Documentation": _score_documentation(metrics),
        "Complexity": _score_complexity(metrics),
        "Structure": _score_structure(metrics),
    }
    overall = round(sum(categories[k] * BRUTAL_STANDARDS[k]["weight"] for k in categories), 1)
    letter, tier = grade_for_score(overall)
    return {"categories": {k: round(v, 1) for k, v in categories.items()}, "overall": overall, "grade": letter, "tier": tier}


# =============================================================================
# 8. PDF REPORT ENGINE  (fpdf2, Twilight-branded, "clean & formatted")
# =============================================================================
_PURPLE_RGB = hex_to_rgb(THEME["purple"])
_ROSE_RGB = hex_to_rgb(THEME["rose"])
_GOLD_RGB = hex_to_rgb(THEME["gold"])
_CRIT_RGB = hex_to_rgb(THEME["critical"])
_LIGHT_FILL_RGB = (238, 234, 250)
_MUTED_RGB = (110, 110, 120)
_DARK_TEXT_RGB = (25, 22, 38)
SEVERITY_PDF_COLOR = {
    "CRITICAL": _CRIT_RGB, "HIGH": _ROSE_RGB, "MEDIUM": _GOLD_RGB, "LOW": hex_to_rgb(THEME["purple_light"]),
}


def _pdf_safe(text: str) -> str:
    """fpdf2's built-in fonts only cover Latin-1. Strip emoji / exotic unicode
    so PDF generation never crashes on AI-generated text."""
    if not text:
        return ""
    return str(text).encode("latin-1", "ignore").decode("latin-1")


class BrutalPDF(FPDF):
    """Branded PDF base: purple header band + footer on every page."""

    def __init__(self, subtitle: str = ""):
        super().__init__()
        self.subtitle = _pdf_safe(subtitle)
        self.set_auto_page_break(auto=True, margin=20)

    def header(self):
        self.set_fill_color(*_PURPLE_RGB)
        self.rect(0, 0, 210, 24, "F")
        self.set_xy(12, 6)
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(255, 255, 255)
        self.cell(0, 9, _pdf_safe(APP_NAME), new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 10)
        self.set_x(12)
        self.cell(0, 6, self.subtitle, new_x="LMARGIN", new_y="NEXT")
        self.set_y(30)
        self.set_text_color(*_DARK_TEXT_RGB)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*_MUTED_RGB)
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        self.cell(0, 10, f"Page {self.page_no()}  ·  Generated by {APP_NAME}  ·  {stamp}", align="C")

    def section_title(self, text: str):
        self.ln(3)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*_PURPLE_RGB)
        self.cell(0, 8, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*_ROSE_RGB)
        self.set_line_width(0.6)
        self.line(self.l_margin, self.get_y(), 210 - self.r_margin, self.get_y())
        self.ln(4)
        self.set_text_color(*_DARK_TEXT_RGB)
        self.set_line_width(0.2)

    def kv_table(self, rows: List[Tuple[str, str]], col_widths=(70, 110)):
        self.set_font("Helvetica", "", 10)
        fill = False
        for k, v in rows:
            self.set_fill_color(*_LIGHT_FILL_RGB) if fill else self.set_fill_color(255, 255, 255)
            self.set_font("Helvetica", "B", 10)
            self.cell(col_widths[0], 8, _pdf_safe(str(k)), border=1, fill=True)
            self.set_font("Helvetica", "", 10)
            self.cell(col_widths[1], 8, _pdf_safe(str(v))[:90], border=1, fill=True, new_x="LMARGIN", new_y="NEXT")
            fill = not fill

    def body_text(self, text: str, size: int = 10):
        self.set_font("Helvetica", "", size)
        self.multi_cell(0, 5.5, _pdf_safe(text))
        self.ln(1)

    def markdown_lite(self, md_text: str):
        """Render a light subset of markdown with real PDF formatting instead
        of dumping raw '**'/'#'/'|' syntax characters onto the page."""
        text = _pdf_safe(md_text)
        for raw_line in text.split("\n"):
            line = raw_line.strip()
            if not line:
                self.ln(2)
                continue
            if line.startswith("### "):
                self._heading(line[4:], 12)
            elif line.startswith("## "):
                self._heading(line[3:], 13)
            elif line.startswith("# "):
                self._heading(line[2:], 15)
            elif line.startswith("|") and line.endswith("|"):
                self._table_row(line)
            elif line.startswith(("- ", "* ")):
                self.set_x(self.l_margin + 4)
                self._inline(f"-  {line[2:]}")
            elif re.match(r"^\d+\.\s", line):
                self.set_x(self.l_margin + 4)
                self._inline(line)
            else:
                self._inline(line)

    def _heading(self, text: str, size: int):
        self.ln(2)
        self.set_font("Helvetica", "B", size)
        self.set_text_color(*_PURPLE_RGB)
        self.multi_cell(0, size * 0.6, text.replace("*", ""))
        self.set_text_color(*_DARK_TEXT_RGB)
        self.ln(1)

    def _table_row(self, line: str):
        cells = [c.strip() for c in line.strip("|").split("|")]
        if all(re.match(r"^:?-{2,}:?$", c) for c in cells if c):
            return
        col_w = (210 - self.l_margin - self.r_margin) / max(len(cells), 1)
        self.set_font("Helvetica", "", 9)
        for c in cells:
            self.cell(col_w, 7, c.replace("**", "")[:40], border=1)
        self.ln(7)

    def _inline(self, text: str, size: int = 10):
        parts = re.split(r"(\*\*[^*]+\*\*)", text)
        self.set_font("Helvetica", "", size)
        for part in parts:
            if not part:
                continue
            if part.startswith("**") and part.endswith("**"):
                self.set_font("Helvetica", "B", size)
                self.write(5.5, part[2:-2])
                self.set_font("Helvetica", "", size)
            else:
                self.write(5.5, part)
        self.ln(7)


def build_full_report_pdf(project_name: str, metrics: ProjectMetrics, ai_analysis: str, security: List[Dict]) -> bytes:
    pdf = BrutalPDF(subtitle=f"AI Code Review Report — {project_name}")
    pdf.add_page()
    pdf.section_title("Project Overview")
    pdf.kv_table([
        ("Total Files", metrics.total_files), ("Total Lines", f"{metrics.total_lines:,}"),
        ("Functions", metrics.total_functions), ("Classes", metrics.total_classes),
        ("Avg. Complexity", metrics.avg_complexity), ("Security Findings", len(security)),
        ("Languages", ", ".join(metrics.languages.keys()) or "—"),
    ])
    pdf.section_title("AI Code Review")
    pdf.markdown_lite(ai_analysis)
    if security:
        pdf.add_page()
        pdf.section_title(f"Security Findings ({len(security)})")
        for f in security[:40]:
            r, g, b = SEVERITY_PDF_COLOR.get(f["severity"], _MUTED_RGB)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(r, g, b)
            pdf.cell(0, 6, _pdf_safe(f"[{f['severity']}] {f['type']}"), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(*_DARK_TEXT_RGB)
            pdf.cell(0, 5.5, _pdf_safe(f"{f['file']} · line {f['line']}"), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
    return bytes(pdf.output())


def build_security_pdf(project_name: str, security: List[Dict]) -> bytes:
    pdf = BrutalPDF(subtitle=f"Security Findings Report — {project_name}")
    pdf.add_page()
    if not security:
        pdf.section_title("Security Findings")
        pdf.body_text("No security issues were detected by the automated scanner.")
        return bytes(pdf.output())
    sev_count: Dict[str, int] = {}
    for f in security:
        sev_count[f["severity"]] = sev_count.get(f["severity"], 0) + 1
    pdf.section_title("Summary")
    pdf.kv_table([(sev, sev_count.get(sev, 0)) for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]])
    pdf.section_title(f"All Findings ({len(security)})")
    for f in security:
        r, g, b = SEVERITY_PDF_COLOR.get(f["severity"], _MUTED_RGB)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(r, g, b)
        pdf.cell(0, 6, _pdf_safe(f"[{f['severity']}] {f['type']}"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(*_DARK_TEXT_RGB)
        pdf.multi_cell(0, 5.5, _pdf_safe(f"{f['file']} · line {f['line']}  —  {f['match']}"))
        pdf.ln(1)
    return bytes(pdf.output())


def build_files_pdf(project_name: str, file_breakdown: List[Dict]) -> bytes:
    pdf = BrutalPDF(subtitle=f"File Inventory — {project_name}")
    pdf.add_page()
    pdf.section_title(f"Analyzed Files ({len(file_breakdown)})")
    headers = ["Path", "Ext", "Lines", "Funcs", "Classes", "Complexity"]
    widths = [78, 16, 20, 20, 22, 24]
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(*_LIGHT_FILL_RGB)
    for h, w in zip(headers, widths):
        pdf.cell(w, 7, h, border=1, fill=True)
    pdf.ln(7)
    pdf.set_font("Helvetica", "", 8)
    for f in file_breakdown:
        row = [str(f.get("path", ""))[-46:], str(f.get("extension", "")), str(f.get("lines", 0)),
               str(f.get("function_count", 0)), str(f.get("class_count", 0)), str(f.get("complexity_score", 0))]
        for val, w in zip(row, widths):
            pdf.cell(w, 6.5, _pdf_safe(val), border=1)
        pdf.ln(6.5)
    return bytes(pdf.output())


def build_tool_output_pdf(tool_name: str, filename: str, content: str) -> bytes:
    pdf = BrutalPDF(subtitle=f"{tool_name} — {filename}")
    pdf.add_page()
    pdf.section_title(tool_name)
    pdf.set_font("Courier", "", 9)
    pdf.multi_cell(0, 5, _pdf_safe(content))
    return bytes(pdf.output())


def build_audit_certificate_pdf(project_name: str, score: Dict[str, Any], metrics: ProjectMetrics) -> bytes:
    pdf = BrutalPDF(subtitle=f"Project Audit Certificate — {project_name}")
    pdf.add_page()
    pdf.section_title("Overall Score")
    pdf.set_font("Helvetica", "B", 30)
    pdf.set_text_color(*_ROSE_RGB)
    pdf.cell(0, 16, _pdf_safe(f"{score['overall']} / 100   ·   Grade {score['grade']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 12)
    pdf.set_text_color(*_DARK_TEXT_RGB)
    pdf.cell(0, 8, _pdf_safe(score["tier"]), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.section_title("Category Breakdown vs. Defined Standards")
    rows = [(cat, f"{val}/100 — {BRUTAL_STANDARDS[cat]['description']}") for cat, val in score["categories"].items()]
    pdf.kv_table(rows, col_widths=(45, 135))
    pdf.section_title("Project Snapshot")
    comment_pct = (metrics.total_comment_lines / metrics.total_non_blank * 100) if metrics.total_non_blank else 0
    pdf.kv_table([
        ("Files", metrics.total_files), ("Lines of Code", f"{metrics.total_lines:,}"),
        ("Avg. Complexity", metrics.avg_complexity), ("Comment Coverage", f"{comment_pct:.1f}%"),
    ])
    return bytes(pdf.output())


def build_dashboard_pdf(username: str, history: List[Dict]) -> bytes:
    pdf = BrutalPDF(subtitle=f"Analysis History — {username}")
    pdf.add_page()
    pdf.section_title(f"{len(history)} Analyses on Record")
    headers = ["Date", "Project", "Files", "Lines", "Issues", "Complexity"]
    widths = [30, 66, 18, 24, 20, 22]
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(*_LIGHT_FILL_RGB)
    for h, w in zip(headers, widths):
        pdf.cell(w, 7, h, border=1, fill=True)
    pdf.ln(7)
    pdf.set_font("Helvetica", "", 8)
    for h in history:
        row = [str(h.get("timestamp", ""))[:16], str(h.get("project_name", ""))[-40:], str(h.get("total_files", 0)),
               str(h.get("total_lines", 0)), str(h.get("security_issues", 0)), str(h.get("avg_complexity", 0))]
        for val, w in zip(row, widths):
            pdf.cell(w, 6.5, _pdf_safe(val), border=1)
        pdf.ln(6.5)
    return bytes(pdf.output())


# =============================================================================
# 9. AUTH / USER MANAGEMENT  (session-scoped mock — see README for limits)
# =============================================================================
def _hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def register_user(username: str, password: str) -> Tuple[bool, str]:
    username = username.strip()
    if not username or not password:
        return False, "Username and password are required."
    if len(password) < 6:
        return False, "Password must be at least 6 characters."
    if username in st.session_state.users_db:
        return False, "That username is already taken."
    salt = pysecrets.token_hex(8)
    st.session_state.users_db[username] = {
        "password_hash": _hash_password(password, salt),
        "salt": salt,
        "joined": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "history": [],
        "audits": [],
    }
    return True, "Account created — you're logged in."


def login_user(username: str, password: str) -> Tuple[bool, str]:
    username = username.strip()
    user = st.session_state.users_db.get(username)
    if not user:
        return False, "No account with that username. Register below."
    if _hash_password(password, user["salt"]) != user["password_hash"]:
        return False, "Incorrect password."
    return True, "Welcome back."


def current_user_record() -> Optional[Dict]:
    uname = st.session_state.get("current_user")
    if not uname:
        return None
    return st.session_state.users_db.get(uname)


def log_analysis_to_history(project_name: str, metrics: ProjectMetrics, security: List[Dict]) -> None:
    """Dashboard: every completed analysis is appended automatically."""
    user = current_user_record()
    if user is None:
        return
    user["history"].append({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "project_name": project_name,
        "total_files": metrics.total_files,
        "total_lines": metrics.total_lines,
        "security_issues": len(security),
        "avg_complexity": metrics.avg_complexity,
    })


def save_project_audit(project_name: str, metrics: ProjectMetrics, security: List[Dict]) -> Dict[str, Any]:
    """Project Audit: an explicit, named, scored save — distinct from the
    automatic Dashboard history."""
    score = compute_brutal_score(metrics, security)
    user = current_user_record()
    if user is not None:
        user["audits"].append({
            "id": pysecrets.token_hex(4),
            "name": project_name,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "overall_score": score["overall"],
            "grade": score["grade"],
            "tier": score["tier"],
            "category_scores": score["categories"],
            "metrics_snapshot": asdict(metrics),
        })
    return score


# =============================================================================
# 10. SESSION STATE
# =============================================================================
def init_session_state() -> None:
    defaults = {
        "users_db": {}, "current_user": None, "is_guest": False, "nav_page": "🔍 Analyzer",
        "analysis_done": False, "ai_analysis": None, "metrics": None, "security_findings": [],
        "files": [], "temp_path": None, "chat_history": [], "code_for_ai": None,
        "project_name": None, "file_contents": {}, "selected_model": DEFAULT_GROQ_MODEL,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


init_session_state()


# =============================================================================
# 11. CHART HELPERS  (Plotly, Twilight-themed)
# =============================================================================
def score_color(s: float) -> str:
    if s >= 8: return THEME["purple_light"]
    if s >= 6: return THEME["gold"]
    if s >= 4: return THEME["rose"]
    return THEME["critical"]


def severity_class(sev: str) -> str:
    return {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low"}.get(sev, "low")


def severity_icon(sev: str) -> str:
    return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}.get(sev, "⚪")


def _plotly_layout_defaults(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(
        paper_bgcolor=THEME["bg"], plot_bgcolor=THEME["surface"],
        font=dict(family="Sora", color=THEME["text"]),
        margin=dict(l=20, r=20, t=30, b=20), height=height,
    )
    return fig


def make_radar_chart(scores: dict) -> go.Figure:
    categories = list(scores.keys())
    values = list(scores.values())
    values_closed, categories_closed = values + [values[0]], categories + [categories[0]]
    fig = go.Figure()
    fig.add_trace(go.Scatterpolar(
        r=values_closed, theta=categories_closed, fill="toself", fillcolor="rgba(183,95,103,0.20)",
        line=dict(color=THEME["rose"], width=2), marker=dict(color=THEME["purple_light"], size=6),
    ))
    fig.update_layout(polar=dict(
        bgcolor=THEME["surface"],
        radialaxis=dict(visible=True, range=[0, 10], color=THEME["text_muted"],
                         gridcolor=THEME["border"], tickfont=dict(size=9, color=THEME["text_muted"])),
        angularaxis=dict(color=THEME["text"], gridcolor=THEME["border"]),
    ))
    return _plotly_layout_defaults(fig, height=320)


def make_lang_chart(languages: dict) -> Optional[go.Figure]:
    if not languages:
        return None
    labels, vals = list(languages.keys()), list(languages.values())
    palette = [THEME["rose"], THEME["purple_light"], THEME["gold"], THEME["purple"], THEME["rose_light"], THEME["critical"], THEME["success"]]
    fig = go.Figure(go.Pie(
        labels=labels, values=vals, marker=dict(colors=palette[:len(labels)], line=dict(color=THEME["bg"], width=2)),
        textfont=dict(family="Sora", size=12, color="#0F0C1A"), hole=0.45,
    ))
    fig.update_layout(legend=dict(bgcolor=THEME["surface"], bordercolor=THEME["border"]))
    return _plotly_layout_defaults(fig, height=280)


def make_complexity_chart(file_breakdown: list) -> go.Figure:
    names = [f["path"].split("/")[-1][:20] for f in file_breakdown[:15]]
    scores = [f.get("complexity_score", 0) for f in file_breakdown[:15]]
    bar_colors = [score_color(min(s / 10, 10)) for s in scores]
    fig = go.Figure(go.Bar(
        y=names, x=scores, orientation="h", marker=dict(color=bar_colors, line=dict(color=THEME["border"], width=1)),
        text=scores, textposition="outside", textfont=dict(color=THEME["text"], size=10),
    ))
    fig.update_layout(xaxis=dict(color=THEME["text_muted"], gridcolor=THEME["border"]), yaxis=dict(color=THEME["text"]),
                       font=dict(family="JetBrains Mono", size=11, color=THEME["text"]))
    return _plotly_layout_defaults(fig, height=max(200, len(names) * 28))


def make_comment_gauge(coverage_pct: float) -> go.Figure:
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=round(coverage_pct, 1),
        number={"suffix": "%", "font": {"color": THEME["rose_light"], "size": 34, "family": "Sora"}},
        gauge={
            "axis": {"range": [0, 50], "tickcolor": THEME["text_muted"]}, "bar": {"color": THEME["rose"]},
            "bgcolor": THEME["surface"], "bordercolor": THEME["border"],
            "steps": [
                {"range": [0, 10], "color": THEME["purple_dark"]},
                {"range": [10, 25], "color": THEME["purple"]},
                {"range": [25, 50], "color": THEME["purple_light"]},
            ],
            "threshold": {"line": {"color": THEME["gold"], "width": 3}, "value": 15},
        },
        title={"text": "Comment Ratio", "font": {"color": THEME["text_muted"]}},
    ))
    return _plotly_layout_defaults(fig, height=280)


def make_history_chart(history: list) -> Optional[go.Figure]:
    """Dashboard: metrics over time."""
    if not history:
        return None
    df = pd.DataFrame(history)
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=df["timestamp"], y=df["avg_complexity"], name="Avg Complexity",
                              mode="lines+markers", line=dict(color=THEME["rose"], width=2)))
    fig.add_trace(go.Scatter(x=df["timestamp"], y=df["security_issues"], name="Security Issues",
                              mode="lines+markers", line=dict(color=THEME["gold"], width=2), yaxis="y2"))
    fig.update_layout(
        xaxis=dict(color=THEME["text_muted"], gridcolor=THEME["border"], title="Analysis Run"),
        yaxis=dict(color=THEME["text_muted"], gridcolor=THEME["border"], title="Avg Complexity"),
        yaxis2=dict(overlaying="y", side="right", title="Security Issues", color=THEME["text_muted"]),
        legend=dict(bgcolor=THEME["surface"], bordercolor=THEME["border"], orientation="h", y=1.15),
    )
    return _plotly_layout_defaults(fig, height=340)


def make_score_gauge(score: float) -> go.Figure:
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score, number={"suffix": " / 100", "font": {"color": THEME["rose_light"], "size": 30, "family": "Sora"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": THEME["text_muted"]}, "bar": {"color": THEME["rose"]},
            "bgcolor": THEME["surface"], "bordercolor": THEME["border"],
            "steps": [
                {"range": [0, 50], "color": THEME["purple_dark"]},
                {"range": [50, 80], "color": THEME["purple"]},
                {"range": [80, 100], "color": THEME["purple_light"]},
            ],
        },
    ))
    return _plotly_layout_defaults(fig, height=260)


def metric_card_html(value: str, label: str) -> str:
    return f'<div class="metric-card"><div class="metric-num">{value}</div><div class="metric-lbl">{label}</div></div>'


def score_card_html(value: str, label: str, color: str) -> str:
    return f'<div class="score-card"><div class="score-num" style="color:{color}">{value}</div><div class="score-lbl">{label}</div></div>'


def grade_badge_html(grade: str, tier: str) -> str:
    return f'<span class="brutal-badge">{tier} · Grade {grade}</span>'


# =============================================================================
# 12. SIDEBAR  (auth mock + navigation + analyzer configuration)
# =============================================================================
def render_sidebar() -> Dict[str, Any]:
    settings: Dict[str, Any] = {
        "extensions": [".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs"],
        "exclude_input": "node_modules,.git,__pycache__,dist,build,.venv,env",
        "max_files": 15, "max_chars": 2500,
    }
    with st.sidebar:
        st.markdown(f"## {APP_ICON} {APP_NAME}")
        logged_out = not st.session_state.current_user and not st.session_state.is_guest

        if logged_out:
            st.caption(APP_TAGLINE)
            st.markdown("---")
            tab_login, tab_register = st.tabs(["Log In", "Register"])
            with tab_login:
                with st.form("login_form"):
                    u = st.text_input("Username", key="login_u")
                    p = st.text_input("Password", type="password", key="login_p")
                    if st.form_submit_button("Log In", use_container_width=True):
                        ok, msg = login_user(u, p)
                        if ok:
                            st.session_state.current_user = u.strip()
                            st.rerun()
                        else:
                            st.error(msg)
            with tab_register:
                with st.form("register_form"):
                    u = st.text_input("Choose a username", key="reg_u")
                    p = st.text_input("Choose a password", type="password", key="reg_p")
                    p2 = st.text_input("Confirm password", type="password", key="reg_p2")
                    if st.form_submit_button("Create Account", use_container_width=True):
                        if p != p2:
                            st.error("Passwords don't match.")
                        else:
                            ok, msg = register_user(u, p)
                            if ok:
                                st.session_state.current_user = u.strip()
                                st.rerun()
                            else:
                                st.error(msg)
            st.markdown("---")
            if st.button("Continue as Guest", use_container_width=True):
                st.session_state.is_guest = True
                st.rerun()
            st.caption("Guest sessions don't save history or audits.")

        else:
            if st.session_state.current_user:
                user = current_user_record()
                st.markdown(f"### 👋 {st.session_state.current_user}")
                st.caption(f"Member since {user['joined']}" if user else "")
            else:
                st.markdown("### 👤 Guest")
                st.caption("Log in to save history & audits.")

            if st.button("Log Out", use_container_width=True):
                st.session_state.current_user = None
                st.session_state.is_guest = False
                st.rerun()

            st.markdown("---")
            nav_options = ["🔍 Analyzer", "📊 Dashboard", "🏆 Project Audit"]
            st.session_state.nav_page = st.radio("Navigate", nav_options, index=nav_options.index(st.session_state.nav_page))
            st.markdown("---")

            st.markdown("### ⚙️ Configuration")
            model_choice = st.selectbox("AI Model", GROQ_MODEL_OPTIONS, index=GROQ_MODEL_OPTIONS.index(DEFAULT_GROQ_MODEL))
            if model_choice == "Custom model ID…":
                custom = st.text_input("Custom Groq model ID", value=st.session_state.selected_model)
                st.session_state.selected_model = custom.strip() or DEFAULT_GROQ_MODEL
            else:
                st.session_state.selected_model = model_choice
            st.caption(f"[Browse current Groq models]({GROQ_MODELS_DOCS_URL})")

            depth = st.select_slider("🔬 Analysis Depth", options=["Quick", "Standard", "Deep", "Exhaustive"], value="Standard")
            depth_map = {"Quick": (5, 1000), "Standard": (15, 2500), "Deep": (25, 4000), "Exhaustive": (40, 6000)}
            max_files, max_chars = depth_map[depth]
            st.caption(f"📁 Up to {max_files} files · {max_chars:,} chars/file")

            extensions = st.multiselect("📄 File Extensions", sorted(DEFAULT_EXTENSIONS),
                                         default=[".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs"])
            exclude_input = st.text_input("🚫 Exclude Dirs", value="node_modules,.git,__pycache__,dist,build,.venv,env")

            settings = {"extensions": extensions, "exclude_input": exclude_input, "max_files": max_files, "max_chars": max_chars}

            st.markdown("---")
            with st.expander("📋 How to Use"):
                st.markdown(
                    "1. Upload a ZIP **or** paste a GitHub URL\n2. Choose analysis depth\n"
                    "3. Click **Analyze Project**\n4. Explore Review · Security · Charts · Files · Dev Tools · Chat\n"
                    "5. Save to **Project Audit** to rank it against standards"
                )

            if st.button("🗑️ Clear Temp Files", use_container_width=True):
                cleanup_temp_dir(st.session_state.temp_path)
                st.session_state.temp_path = None
                st.success("Cleared")

            st.markdown("---")
            st.caption(f"Built with Groq + LangChain · {APP_NAME}")

    return settings


# =============================================================================
# LANDING VIEW  (logged-out state)
# =============================================================================
def render_landing() -> None:
    st.markdown(f"""
<div class="brutal-hero">
  <h1>{APP_ICON} {APP_NAME}</h1>
  <p>{APP_TAGLINE} Upload a codebase, get an AI-powered review, a security scan,
  and a defensible quality score — in minutes.</p>
</div>
""", unsafe_allow_html=True)
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown('<p class="sec-header">🤖 AI Code Review</p>', unsafe_allow_html=True)
        st.write("Groq-powered analysis of architecture, quality, and risk — with a scored breakdown.")
    with c2:
        st.markdown('<p class="sec-header">🛡️ Security Scanning</p>', unsafe_allow_html=True)
        st.write("Pattern-based detection of secrets, injection risks, and other common vulnerabilities.")
    with c3:
        st.markdown('<p class="sec-header">🏆 Project Audit</p>', unsafe_allow_html=True)
        st.write("Save codebases and rank them against defined engineering standards over time.")
    st.info("👈 Log in or continue as a guest in the sidebar to get started.")


# =============================================================================
# PAGE: ANALYZER
# =============================================================================
def render_analyzer_page(settings: Dict[str, Any]) -> None:
    st.markdown(f"""
<div class="brutal-hero">
  <h1>{APP_ICON} {APP_NAME} Analyzer</h1>
  <p>Advanced code review · Security scanning · AI insights · Charts · Dev tools · AI Chat</p>
</div>
""", unsafe_allow_html=True)

    api_key = get_api_key()
    if not api_key:
        st.error(
            "**GROQ_API_KEY is not configured.** Add it under Streamlit Cloud → "
            "Settings → Secrets (see README.md for step-by-step instructions)."
        )
        st.stop()

    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.markdown("### 📦 Upload ZIP")
        uploaded_zip = st.file_uploader("Drop your project ZIP here", type=["zip"])
    with c2:
        st.markdown("### 🌐 GitHub URL")
        github_url = st.text_input("Paste a public GitHub repository URL", placeholder="https://github.com/user/repo")

    analyze_btn = st.button("🚀 Analyze Project", use_container_width=True)

    if analyze_btn:
        if not uploaded_zip and not github_url.strip():
            st.error("Please upload a ZIP file or enter a GitHub URL.")
            st.stop()

        if st.session_state.temp_path:
            cleanup_temp_dir(st.session_state.temp_path)

        project_path, project_name = None, None
        if uploaded_zip:
            with st.spinner("📦 Extracting ZIP..."):
                project_path = extract_zip(uploaded_zip)
                project_name = uploaded_zip.name
        elif github_url.strip():
            with st.spinner("🌐 Cloning repository..."):
                try:
                    project_path = clone_repo(github_url.strip())
                    project_name = github_url.strip().rstrip("/").split("/")[-1]
                except Exception as e:
                    st.error(f"Failed to clone repository: {e}")
                    st.stop()

        st.session_state.temp_path = project_path
        st.session_state.project_name = project_name
        exclude_set = set(d.strip() for d in settings["exclude_input"].split(",") if d.strip())

        with st.spinner("🔍 Scanning files and computing metrics..."):
            analyzer = CodeAnalyzer(
                project_path,
                extensions=set(settings["extensions"]) if settings["extensions"] else DEFAULT_EXTENSIONS,
                exclude_dirs=exclude_set, max_files=settings["max_files"], max_chars_per_file=settings["max_chars"],
                relevance_sort=True,
            )
            files = analyzer.collect_files()
            if not files:
                st.warning("No matching code files found. Try adjusting extensions or exclude dirs.")
                st.stop()
            metrics = analyzer.compute_metrics(files)
            code_for_ai = analyzer.get_code_for_ai(files)
            security_findings = []
            for fi in files:
                found = SecurityScanner.scan(fi.content_preview)
                for ff in found:
                    ff["file"] = fi.path
                security_findings.extend(found)
            file_contents = {fi.path: fi.content_preview for fi in files}

        st.session_state.files = files
        st.session_state.metrics = metrics
        st.session_state.security_findings = security_findings
        st.session_state.code_for_ai = code_for_ai
        st.session_state.file_contents = file_contents
        st.session_state.chat_history = []

        with st.spinner(f"🤖 AI is analyzing your codebase ({st.session_state.selected_model})..."):
            start_t = time.time()
            try:
                llm = get_llm(api_key, st.session_state.selected_model)
                ai_client = AIClient(llm)
                ai_analysis = ai_client.analyze(code_for_ai, metrics, security_findings)
                st.session_state.ai_analysis = ai_analysis
                st.session_state.analysis_done = True
                log_analysis_to_history(project_name or "Untitled Project", metrics, security_findings)
                st.success(f"✅ Analysis completed in {time.time() - start_t:.1f}s")
            except Exception as e:
                st.error(f"AI analysis failed: {e}")
                st.stop()

    if st.session_state.analysis_done and st.session_state.metrics:
        _render_analysis_results()


def _render_analysis_results() -> None:
    metrics: ProjectMetrics = st.session_state.metrics
    ai_analysis: str = st.session_state.ai_analysis
    security_findings: List[Dict] = st.session_state.security_findings
    file_contents: Dict[str, str] = st.session_state.file_contents or {}
    project_name = st.session_state.project_name or "Untitled Project"

    st.markdown("---")
    st.markdown('<p class="sec-header">📊 Project Overview</p>', unsafe_allow_html=True)
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    overview = [
        (m1, str(metrics.total_files), "Files"), (m2, f"{metrics.total_lines:,}", "Lines of Code"),
        (m3, str(metrics.total_functions), "Functions"), (m4, str(metrics.total_classes), "Classes"),
        (m5, str(len(security_findings)), "Security Issues"), (m6, f"{metrics.avg_complexity:.1f}", "Avg Complexity"),
    ]
    for col, val, lbl in overview:
        col.markdown(metric_card_html(val, lbl), unsafe_allow_html=True)

    st.markdown("")
    lang_tags = " ".join(f'<span class="tag">{lang} ({cnt})</span>' for lang, cnt in metrics.languages.items())
    st.markdown(f'<p class="sec-header">🗣️ Languages</p>{lang_tags}', unsafe_allow_html=True)

    save_col, _ = st.columns([1, 3])
    with save_col:
        if st.button("🏆 Save to Project Audit", use_container_width=True):
            score = save_project_audit(project_name, metrics, security_findings)
            st.success(f"Saved — Grade {score['grade']} ({score['overall']}/100). See the Project Audit page.")

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(["🤖 AI Review", "🛡️ Security", "📈 Charts", "📁 Files", "🛠️ Dev Tools", "💬 AI Chat"])

    # ── TAB 1: AI Review ─────────────────────────────────────────────────
    with tab1:
        st.markdown(ai_analysis)
        st.markdown("---")
        st.markdown('<p class="sec-header">⬇️ Download Report</p>', unsafe_allow_html=True)
        pdf_bytes = build_full_report_pdf(project_name, metrics, ai_analysis, security_findings)
        st.download_button("📥 Download Full Report (PDF)", pdf_bytes, "brutalai_report.pdf", "application/pdf", use_container_width=True)

    # ── TAB 2: Security ──────────────────────────────────────────────────
    with tab2:
        if not security_findings:
            st.success("✅ No security issues detected by automated scanner.")
        else:
            sev_count: Dict[str, int] = {}
            for f in security_findings:
                sev_count[f["severity"]] = sev_count.get(f["severity"], 0) + 1
            sc1, sc2, sc3, sc4 = st.columns(4)
            for col, sev, cls in [(sc1, "CRITICAL", THEME["critical"]), (sc2, "HIGH", THEME["rose"]),
                                   (sc3, "MEDIUM", THEME["gold"]), (sc4, "LOW", THEME["purple_light"])]:
                col.markdown(score_card_html(str(sev_count.get(sev, 0)), sev, cls), unsafe_allow_html=True)

            st.markdown(f"**{len(security_findings)} potential issue(s) found:**")
            for find in security_findings:
                sev = find["severity"]
                st.markdown(
                    f'<div class="finding-card {severity_class(sev)}">{severity_icon(sev)} '
                    f'<strong>[{sev}] {find["type"]}</strong> — '
                    f'<span style="color:var(--text-muted)">{find["file"]}</span> line {find["line"]}<br>'
                    f'<code>{find["match"]}</code></div>', unsafe_allow_html=True,
                )
        pdf_bytes = build_security_pdf(project_name, security_findings)
        st.download_button("⬇️ Download Security Report (PDF)", pdf_bytes, "brutalai_security.pdf", "application/pdf", use_container_width=True)

    # ── TAB 3: Charts ────────────────────────────────────────────────────
    with tab3:
        ch1, ch2 = st.columns([1, 1])
        with ch1:
            st.markdown('<p class="sec-header">🗣️ Language Distribution</p>', unsafe_allow_html=True)
            lang_fig = make_lang_chart(metrics.languages)
            if lang_fig:
                st.plotly_chart(lang_fig, use_container_width=True)
        with ch2:
            st.markdown('<p class="sec-header">📊 Comment Coverage</p>', unsafe_allow_html=True)
            cov = (metrics.total_comment_lines / metrics.total_non_blank * 100) if metrics.total_non_blank else 0
            st.plotly_chart(make_comment_gauge(cov), use_container_width=True)

        st.markdown('<p class="sec-header">🧩 File Complexity Scores</p>', unsafe_allow_html=True)
        if metrics.file_breakdown:
            st.plotly_chart(make_complexity_chart(metrics.file_breakdown), use_container_width=True)

        st.markdown('<p class="sec-header">🏆 Quality Radar (from AI analysis)</p>', unsafe_allow_html=True)
        score_matches = re.findall(r"\|\s*([\w ]+?)\s*\|\s*(\d+)/10", ai_analysis)
        if score_matches and len({k.strip() for k, _ in score_matches}) >= 3:
            extracted_scores = {k.strip(): int(v) for k, v in score_matches}
            st.plotly_chart(make_radar_chart(extracted_scores), use_container_width=True)
        else:
            st.info("AI scores not parsed yet — showing placeholder radar.")
            default_scores = {"Maintainability": 5, "Security": 5, "Performance": 5, "Documentation": 5, "Architecture": 5}
            st.plotly_chart(make_radar_chart(default_scores), use_container_width=True)

    # ── TAB 4: Files ─────────────────────────────────────────────────────
    with tab4:
        st.markdown('<p class="sec-header">📁 Analyzed Files</p>', unsafe_allow_html=True)
        if metrics.file_breakdown:
            df_files = pd.DataFrame(metrics.file_breakdown)
            display_cols = [c for c in ["path", "extension", "lines", "non_blank_lines", "function_count", "class_count", "complexity_score", "size"] if c in df_files.columns]
            st.dataframe(df_files[display_cols], use_container_width=True)
            pdf_bytes = build_files_pdf(project_name, metrics.file_breakdown)
            st.download_button("⬇️ Download File Inventory (PDF)", pdf_bytes, "brutalai_files.pdf", "application/pdf", use_container_width=True)

        st.markdown('<p class="sec-header">🔍 View File Content</p>', unsafe_allow_html=True)
        if file_contents:
            selected_file = st.selectbox("Choose a file to preview", list(file_contents.keys()))
            if selected_file:
                ext = selected_file.rsplit(".", 1)[-1] if "." in selected_file else "text"
                st.code(file_contents[selected_file], language=ext)

    # ── TAB 5: Dev Tools ─────────────────────────────────────────────────
    with tab5:
        st.markdown('<p class="sec-header">🛠️ AI-Powered Developer Tools</p>', unsafe_allow_html=True)
        tool_col1, tool_col2 = st.columns([1, 2])
        with tool_col1:
            tool_choice = st.radio("Select Tool", ["📝 Generate Docstrings", "🧪 Generate Unit Tests", "🎓 Explain Code", "⚡ Optimize Code"])
            tool_file = st.selectbox("File to process", list(file_contents.keys()), key="tool_file") if file_contents else None
            run_tool = st.button("▶️ Run Tool", use_container_width=True)
        with tool_col2:
            if run_tool and tool_file and file_contents:
                code_snippet = file_contents[tool_file]
                ext_lang = tool_file.rsplit(".", 1)[-1] if "." in tool_file else "python"
                with st.spinner(f"🤖 Running {tool_choice}..."):
                    try:
                        llm = get_llm(get_api_key(), st.session_state.selected_model)
                        ai_client = AIClient(llm)
                        if "Docstring" in tool_choice:
                            result = ai_client.generate_docstring(code_snippet, ext_lang)
                        elif "Tests" in tool_choice:
                            result = ai_client.generate_tests(code_snippet, ext_lang)
                        elif "Explain" in tool_choice:
                            result = ai_client.explain_code(code_snippet)
                        else:
                            result = ai_client.optimize_code(code_snippet, ext_lang)
                        st.markdown(result)
                        pdf_bytes = build_tool_output_pdf(tool_choice, tool_file, result)
                        st.download_button("⬇️ Download Result (PDF)", pdf_bytes, "brutalai_tool_output.pdf", "application/pdf", use_container_width=True)
                    except Exception as e:
                        st.error(f"Tool failed: {e}")
            else:
                st.info("Select a file and click **▶️ Run Tool** to get AI-powered output.")

    # ── TAB 6: AI Chat ───────────────────────────────────────────────────
    with tab6:
        st.markdown('<p class="sec-header">💬 Chat with AI About Your Codebase</p>', unsafe_allow_html=True)
        st.caption("Ask anything about your code, architecture, bugs, optimizations, etc.")

        for msg in st.session_state.chat_history:
            css_cls = "chat-user" if msg["role"] == "user" else "chat-ai"
            icon = "🧑" if msg["role"] == "user" else "🤖"
            st.markdown(f'<div class="{css_cls}">{icon} {msg["content"]}</div>', unsafe_allow_html=True)

        chat_input = st.text_input("Your question", placeholder="e.g. What are the biggest risks in this codebase?")
        chat_col1, chat_col2 = st.columns([4, 1])
        send_btn = chat_col1.button("Send 💬", use_container_width=True)
        clear_btn = chat_col2.button("Clear 🗑️", use_container_width=True)

        if clear_btn:
            st.session_state.chat_history = []
            st.rerun()

        if send_btn and chat_input.strip():
            st.session_state.chat_history.append({"role": "user", "content": chat_input})
            with st.spinner("🤖 Thinking..."):
                try:
                    llm = get_llm(get_api_key(), st.session_state.selected_model)
                    ai_client = AIClient(llm)
                    is_first_turn = len(st.session_state.chat_history) == 1
                    effective_message = chat_input
                    if is_first_turn:
                        effective_message = (
                            f"(Codebase context — Files: {metrics.total_files}, Lines: {metrics.total_lines}, "
                            f"Functions: {metrics.total_functions}, Classes: {metrics.total_classes}, "
                            f"Languages: {', '.join(metrics.languages.keys())}, "
                            f"Security issues: {len(security_findings)}. "
                            f"AI review summary: {ai_analysis[:800]})\n\nQuestion: {chat_input}"
                        )
                    reply = ai_client.chat(st.session_state.chat_history[:-1], effective_message)
                    st.session_state.chat_history.append({"role": "assistant", "content": reply})
                    st.rerun()
                except Exception as e:
                    st.error(f"Chat failed: {e}")


# =============================================================================
# PAGE: DASHBOARD
# =============================================================================
def render_dashboard_page() -> None:
    st.markdown(f"""
<div class="brutal-hero">
  <h1>📊 Dashboard</h1>
  <p>Every analysis you run is logged here automatically — track metrics across your projects over time.</p>
</div>
""", unsafe_allow_html=True)

    if not st.session_state.current_user:
        st.warning("You're browsing as a guest — history isn't saved. Register in the sidebar to keep a persistent dashboard.")
        return

    user = current_user_record()
    history = user["history"] if user else []

    if not history:
        st.info("No analyses yet. Run one from the **Analyzer** page and it will show up here.")
        return

    total_runs = len(history)
    total_issues = sum(h["security_issues"] for h in history)
    avg_c = round(sum(h["avg_complexity"] for h in history) / total_runs, 1)
    m1, m2, m3, m4 = st.columns(4)
    m1.markdown(metric_card_html(str(total_runs), "Analyses Run"), unsafe_allow_html=True)
    m2.markdown(metric_card_html(str(total_issues), "Total Issues Found"), unsafe_allow_html=True)
    m3.markdown(metric_card_html(str(avg_c), "Avg Complexity"), unsafe_allow_html=True)
    m4.markdown(metric_card_html(str(len(user["audits"])), "Saved Audits"), unsafe_allow_html=True)

    st.markdown('<p class="sec-header">📈 Metrics Over Time</p>', unsafe_allow_html=True)
    hist_fig = make_history_chart(history)
    if hist_fig:
        st.plotly_chart(hist_fig, use_container_width=True)

    st.markdown('<p class="sec-header">🗂️ Analysis History</p>', unsafe_allow_html=True)
    df_hist = pd.DataFrame(history).sort_values("timestamp", ascending=False)
    st.dataframe(df_hist, use_container_width=True)

    pdf_bytes = build_dashboard_pdf(st.session_state.current_user, history)
    dl_col, clear_col = st.columns(2)
    with dl_col:
        st.download_button("⬇️ Export History (PDF)", pdf_bytes, "brutalai_dashboard.pdf", "application/pdf", use_container_width=True)
    with clear_col:
        if st.button("🗑️ Clear History", use_container_width=True):
            user["history"] = []
            st.rerun()


# =============================================================================
# PAGE: PROJECT AUDIT
# =============================================================================
def render_audit_page() -> None:
    st.markdown(f"""
<div class="brutal-hero">
  <h1>🏆 Project Audit</h1>
  <p>Save analyzed codebases and see how they rank against {APP_NAME}'s defined engineering standards.</p>
</div>
""", unsafe_allow_html=True)

    if not st.session_state.current_user:
        st.warning("You're browsing as a guest — audits aren't saved. Register in the sidebar to build a persistent portfolio.")
        return

    with st.expander("📐 Defined Standards"):
        for cat, spec in BRUTAL_STANDARDS.items():
            st.markdown(f"**{cat}** (weight {int(spec['weight'] * 100)}%) — {spec['description']}")

    if st.session_state.analysis_done and st.session_state.metrics:
        st.markdown('<p class="sec-header">💾 Save Current Analysis</p>', unsafe_allow_html=True)
        default_name = st.session_state.project_name or "Untitled Project"
        audit_name = st.text_input("Name this audit", value=default_name)
        if st.button("🏆 Score & Save", use_container_width=True):
            score = save_project_audit(audit_name, st.session_state.metrics, st.session_state.security_findings)
            st.success(f"Saved **{audit_name}** — Grade {score['grade']} ({score['overall']}/100)")
        st.markdown("---")

    user = current_user_record()
    audits = user["audits"] if user else []

    if not audits:
        st.info("No audits saved yet. Analyze a project on the **Analyzer** page, then save it here.")
        return

    st.markdown('<p class="sec-header">🥇 Your Leaderboard</p>', unsafe_allow_html=True)
    ranked = sorted(audits, key=lambda a: a["overall_score"], reverse=True)
    for i, a in enumerate(ranked, start=1):
        st.markdown(
            f'<div class="leaderboard-row"><div><span class="leaderboard-rank">#{i}</span> '
            f'<strong>{a["name"]}</strong> <span style="color:var(--text-muted)">· {a["timestamp"]}</span></div>'
            f'<div>{grade_badge_html(a["grade"], a["tier"])} &nbsp;<strong>{a["overall_score"]}/100</strong></div></div>',
            unsafe_allow_html=True,
        )

    st.markdown('<p class="sec-header">🔎 Audit Detail</p>', unsafe_allow_html=True)
    names = [f'{a["name"]} ({a["timestamp"]})' for a in ranked]
    selected_idx = st.selectbox("Choose a saved audit", range(len(ranked)), format_func=lambda i: names[i])
    selected = ranked[selected_idx]

    gc1, gc2 = st.columns([1, 2])
    with gc1:
        st.plotly_chart(make_score_gauge(selected["overall_score"]), use_container_width=True)
        st.markdown(grade_badge_html(selected["grade"], selected["tier"]), unsafe_allow_html=True)
    with gc2:
        for cat, val in selected["category_scores"].items():
            st.markdown(f"**{cat}** — {val}/100")
            st.progress(min(int(val), 100) / 100)

    snap = selected["metrics_snapshot"]
    reconstructed_metrics = ProjectMetrics(**snap)
    pdf_bytes = build_audit_certificate_pdf(
        selected["name"],
        {"overall": selected["overall_score"], "grade": selected["grade"], "tier": selected["tier"], "categories": selected["category_scores"]},
        reconstructed_metrics,
    )
    dl_col, del_col = st.columns(2)
    with dl_col:
        st.download_button("📜 Download Audit Certificate (PDF)", pdf_bytes, "brutalai_audit_certificate.pdf", "application/pdf", use_container_width=True)
    with del_col:
        if st.button("🗑️ Delete This Audit", use_container_width=True):
            user["audits"] = [a for a in user["audits"] if a["id"] != selected["id"]]
            st.rerun()


# =============================================================================
# 13. ROUTER
# =============================================================================
_settings = render_sidebar()

if not st.session_state.current_user and not st.session_state.is_guest:
    render_landing()
else:
    _page = st.session_state.nav_page
    if _page == "🔍 Analyzer":
        render_analyzer_page(_settings)
    elif _page == "📊 Dashboard":
        render_dashboard_page()
    else:
        render_audit_page()
