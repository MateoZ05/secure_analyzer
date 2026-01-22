from __future__ import annotations
import argparse
import hashlib
import ast
import json
import sys
import os
import fnmatch
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Optional, Tuple

# -------------------- Data --------------------

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    description: str
    file: str
    line: int
    column: int
    snippet: str
    tags: List[str]

DEFAULT_EXCLUDES = [
    "**/.git/**",
    "**/.venv/**",
    "**/venv/**",
    "**/__pycache__/**",
]

DEFAULT_IGNORE_FILENAME = ".seccodescanignore"
DEFAULT_BASELINE_FILENAME = ".seccodescan.baseline.json"

# -------------------- Helpers --------------------

def find_project_root(start: Path) -> Path:
    """Return start or nearest ancestor that contains a VCS dir or pyproject,
    else the starting path."""
    cur = start.resolve()
    while True:
        if (cur / ".git").exists() or (cur / "pyproject.toml").exists():
            return cur
        if cur.parent == cur:
            return start.resolve()
        cur = cur.parent

def find_ignore_file(start: Path, filename: str = DEFAULT_IGNORE_FILENAME) -> Path | None:
    """Walk up from start to root and return first existing ignore file."""
    cur = start.resolve()
    while True:
        cand = cur / filename
        if cand.exists():
            return cand
        if cur.parent == cur:
            return None
        cur = cur.parent

def load_ignore_patterns(ignore_file: Path) -> list[str]:
    patterns = []
    for line in ignore_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns

def ensure_parent_dir(p: str) -> None:
    parent = os.path.dirname(os.path.abspath(p))
    if parent:
        os.makedirs(parent, exist_ok=True)

def severity_rank(sev: str) -> int:
    lookup = {"NOTE":0, "LOW":1, "MEDIUM":2, "HIGH":3, "CRITICAL":4}
    return lookup.get(sev.upper(), 0)


def is_text_file(p: Path, blocksize: int = 1024) -> bool:
    try:
        with p.open('rb') as f:
            chunk = f.read(blocksize)
        if b'\x00' in chunk:
            return False
        # Try decode as UTF-8 with errors ignored
        chunk.decode('utf-8', errors='ignore')
        return True
    except Exception:
        return False

def iter_all_text_files(root: Path, exclude_globs: List[str]):
    for fp in root.rglob('*'):
        if not fp.is_file():
            continue
        rel = str(fp.relative_to(root))
        # Apply exclude globs
        if any(fnmatch.fnmatch(rel, pat) for pat in exclude_globs):
            continue
        # Skip obvious binary / large files
        if fp.stat().st_size > 5 * 1024 * 1024:
            continue
        if is_text_file(fp):
            yield fp
def iter_py_files(start_path: str, exclude_globs: List[str]) -> List[str]:
    matched = []
    for root, dirs, files in os.walk(start_path):
        # prune dirs
        keep = []
        for d in dirs:
            d_full = os.path.join(root, d)
            rel = os.path.relpath(d_full, start_path)
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(d_full, pat) for pat in exclude_globs):
                continue
            keep.append(d)
        dirs[:] = keep
        for f in files:
            if not f.endswith(".py"):
                continue
            f_full = os.path.join(root, f)
            relf = os.path.relpath(f_full, start_path)
            if any(fnmatch.fnmatch(relf, pat) or fnmatch.fnmatch(f_full, pat) for pat in exclude_globs):
                continue
            matched.append(f_full)
    return matched

def safe_parse_ast(code: str) -> Optional[ast.AST]:
    try:
        return ast.parse(code)
    except SyntaxError:
        return None

def read_file(p: str) -> str:
    with open(p, "r", encoding="utf-8", errors="ignore") as fh:
        return fh.read()

def get_line_col(node: ast.AST) -> Tuple[int, int]:
    return getattr(node, "lineno", 1), getattr(node, "col_offset", 0)

def snippet_from_line(code: str, line: int) -> str:
    lines = code.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""

def load_ignore_file(root: str, ignore_path: str) -> List[str]:
    patterns: List[str] = []
    full = os.path.join(root, ignore_path)
    if not os.path.isfile(full):
        return patterns
    for line in read_file(full).splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        patterns.append(s)
    return patterns

def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="secure_code_scanner",
        description="Scan source code for common security pitfalls.",
    )
    p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to scan (default: current directory)",
    )
    p.add_argument(
        "-f", "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    # Excludes: you can still allow custom globs, but start with sensible defaults
    p.add_argument(
        "--exclude-glob",
        default=None,
        help='Comma-separated glob(s) to exclude (in addition to defaults).',
    )
    # Ignore behavior
    ig = p.add_mutually_exclusive_group()
    ig.add_argument(
        "--ignore-file",
        help=f"Path to an ignore file (default: auto-discover {DEFAULT_IGNORE_FILENAME})",
    )
    ig.add_argument(
        "--no-ignore",
        action="store_true",
        help="Disable using any ignore file.",
    )
    # Optional: baseline toggles, if you support them
    p.add_argument(
        "--write-baseline",
        action="store_true",
        help=f"Write a baseline to {DEFAULT_BASELINE_FILENAME} at project root.",
    )
    p.add_argument(
        "--no-baseline",
        action="store_true",
        help="Do not apply an existing baseline file.",
    )
    return p.parse_args(argv)

# -------------------- Rules --------------------

import re

class BaseRule:
    id: str = ""
    title: str = ""
    severity: str = ""
    description: str = ""
    tags: List[str] = []

    def check(self, path: str, code: str, root: Optional[ast.AST]) -> List[Finding]:
        return []

class HardcodedCredentialRule(BaseRule):
    id = "PY001"
    title = "Hardcoded credentials or secrets"
    severity = "HIGH"
    description = "Potential hardcoded credential/secret detected. Use env vars or secret managers."
    tags = ["secrets", "hardcoded", "credential"]

    VAR_PAT = re.compile(r"""(?ix)
        (password|passwd|pwd|secret|token|apikey|api_key|auth|key|access[_-]?key|secret[_-]?key)
    """)
    VALUE_PATTERNS = [
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"(?i)secret_key\s*=\s*['\"][A-Za-z0-9/\+=]{16,}['\"]"),
        re.compile(r"(?i)api[_-]?key\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
        re.compile(r"(?i)token\s*=\s*['\"][A-Za-z0-9\.\-_]{16,}['\"]"),
        re.compile(r"(?i)pass(word)?\s*=\s*['\"][^'\"]{6,}['\"]"),
    ]

    def check(self, path, code, root):
        findings: List[Finding] = []
        for i, line in enumerate(code.splitlines(), start=1):
            if line.strip().startswith(('#', '"""', "'''")) or not self.VAR_PAT.search(line):
                continue
            for vp in self.VALUE_PATTERNS:
                m = vp.search(line)
                if m:
                    findings.append(Finding(
                        rule_id=self.id, title=self.title, severity=self.severity,
                        description=self.description + " (regex)",
                        file=path, line=i, column=m.start() + 1,
                        snippet=line.strip(), tags=self.tags
                    ))
                    break
        if root is not None:
            for node in ast.walk(root):
                if isinstance(node, ast.Assign):
                    lhs = []
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            lhs.append(t.id)
                    if not lhs:
                        continue
                    if any(self.VAR_PAT.search(n or "") for n in lhs):
                        if isinstance(node.value, (ast.Str, ast.Bytes)) or (isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes))):
                            line, col = get_line_col(node)
                            findings.append(Finding(
                                rule_id=self.id, title=self.title, severity=self.severity,
                                description=self.description + " (ast constant)",
                                file=path, line=line, column=col + 1,
                                snippet=snippet_from_line(code, line), tags=self.tags
                            ))
        return findings

class UnsafeEvalExecRule(BaseRule):
    id = "PY002"
    title = "Use of eval/exec"
    severity = "HIGH"
    description = "Use of eval/exec can lead to code execution vulnerabilities."
    tags = ["code-exec", "injection"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root is None:
            return findings
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                func = node.func
                name = None
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                if name in {"eval", "exec"}:
                    line, col = get_line_col(node)
                    findings.append(Finding(
                        rule_id=self.id, title=self.title, severity=self.severity,
                        description=self.description,
                        file=path, line=line, column=col + 1,
                        snippet=snippet_from_line(code, line), tags=self.tags
                    ))
        return findings

class InsecureYamlLoadRule(BaseRule):
    id = "PY003"
    title = "yaml.load without SafeLoader/FullLoader"
    severity = "MEDIUM"
    description = "Unsafe YAML deserialization detected. Use yaml.safe_load or specify SafeLoader/FullLoader."
    tags = ["deserialization", "yaml"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root is None:
            return findings
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr == "load":
                    text = snippet_from_line(code, getattr(node, "lineno", 1))
                    has_loader_kw = any((isinstance(kw, ast.keyword) and kw.arg == "Loader") for kw in (node.keywords or []))
                    if "yaml.load" in text and not has_loader_kw:
                        line, col = get_line_col(node)
                        findings.append(Finding(
                            rule_id=self.id, title=self.title, severity=self.severity,
                            description=self.description,
                            file=path, line=line, column=col + 1,
                            snippet=text, tags=self.tags
                        ))
        return findings

class SubprocessShellTrueRule(BaseRule):
    id = "PY004"
    title = "subprocess with shell=True"
    severity = "MEDIUM"
    description = "shell=True can enable command injection. Prefer list args and shell=False."
    tags = ["command-injection", "subprocess"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root is None:
            return findings
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                func = node.func
                callee_name = None
                if isinstance(func, ast.Attribute):
                    value_id = getattr(func.value, "id", "")
                    callee_name = f"{value_id}.{func.attr}"
                elif isinstance(func, ast.Name):
                    callee_name = func.id
                if callee_name and callee_name.startswith("subprocess."):
                    for kw in node.keywords or []:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            line, col = get_line_col(node)
                            findings.append(Finding(
                                rule_id=self.id, title=self.title, severity=self.severity,
                                description=self.description,
                                file=path, line=line, column=col + 1,
                                snippet=snippet_from_line(code, line), tags=self.tags
                            ))
        return findings

class InsecureTempfileMktempRule(BaseRule):
    id = "PY005"
    title = "Use of tempfile.mktemp"
    severity = "LOW"
    description = "tempfile.mktemp is insecure. Use NamedTemporaryFile or mkstemp instead."
    tags = ["tempfile", "insecure"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root is None:
            return findings
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute):
                    if getattr(func.value, "id", "") == "tempfile" and func.attr == "mktemp":
                        line, col = get_line_col(node)
                        findings.append(Finding(
                            rule_id=self.id, title=self.title, severity=self.severity,
                            description=self.description,
                            file=path, line=line, column=col + 1,
                            snippet=snippet_from_line(code, line), tags=self.tags
                        ))
        return findings

class WeakMD5Rule(BaseRule):
    id = "PY006"
    title = "Weak hash (MD5)"
    severity = "LOW"
    description = "MD5 is considered weak; prefer SHA-256."
    tags = ["crypto", "hash"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root:
            for node in ast.walk(root):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if getattr(node.func.value, "id", "") == "hashlib" and node.func.attr == "md5":
                        line, col = get_line_col(node)
                        findings.append(Finding(
                            rule_id=self.id, title=self.title, severity=self.severity,
                            description=self.description, file=path, line=line, column=col+1,
                            snippet=snippet_from_line(code, line), tags=self.tags
                        ))
        return findings


class PickleLoadsRule(BaseRule):
    id = "PY007"
    title = "Unsafe deserialization (pickle.loads/load)"
    severity = "HIGH"
    description = "pickle load/loads can execute arbitrary code. Avoid on untrusted data."
    tags = ["deserialization", "pickle", "code-exec"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root:
            for node in ast.walk(root):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if getattr(node.func.value, "id", "") == "pickle" and node.func.attr in {"loads", "load"}:
                        line, col = get_line_col(node)
                        findings.append(Finding(
                            rule_id=self.id, title=self.title, severity=self.severity,
                            description=self.description, file=path, line=line, column=col+1,
                            snippet=snippet_from_line(code, line), tags=self.tags
                        ))
        return findings


class InsecureChmod777Rule(BaseRule):
    id = "PY008"
    title = "Overly permissive file mode (0o777)"
    severity = "MEDIUM"
    description = "Avoid world-writable/exec perms. Use least privilege."
    tags = ["permissions", "filesystem"]

    def check(self, path, code, root):
        findings: List[Finding] = []
        if root:
            for node in ast.walk(root):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if getattr(node.func.value, "id", "") == "os" and node.func.attr == "chmod":
                        if node.args and isinstance(node.args[-1], ast.Constant) and isinstance(node.args[-1].value, int):
                            mode = node.args[-1].value
                            # quick check for "777-ish": world write+read+exec
                            if mode & 0o222 and mode & 0o444 and mode & 0o111:
                                line, col = get_line_col(node)
                                findings.append(Finding(
                                    rule_id=self.id, title=self.title, severity=self.severity,
                                    description=self.description, file=path, line=line, column=col+1,
                                    snippet=snippet_from_line(code, line), tags=self.tags
                                ))
        return findings
    
def is_text_file(path, max_bytes=4096):
    try:
        with open(path, "rb") as f:
            chunk = f.read(max_bytes)
        if b"\x00" in chunk:
            return False
        # try decoding a small chunk
        chunk.decode("utf-8", errors="strict")
        return True
    except Exception:
        return False

ALL_RULES: List[BaseRule] = [
    HardcodedCredentialRule(),
    UnsafeEvalExecRule(),
    InsecureYamlLoadRule(),
    SubprocessShellTrueRule(),
    InsecureTempfileMktempRule(),
    WeakMD5Rule(),
    PickleLoadsRule(),
    InsecureChmod777Rule(),
]
AWS_ACCESS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
AWS_SECRET = re.compile(r"(?i)\baws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?")
PRIV_KEY   = re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PRIVATE) KEY-----")
SECRET_RULES = [
    ("PY001", "Hardcoded credentials or secrets", [AWS_ACCESS, AWS_SECRET, PRIV_KEY]),
]
DEFAULT_EXTS = {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".env", ".ini", ".cfg", ".toml", ".sh", ".java", ".go"}

def iter_candidate_files(root, exclude_patterns, all_files):
    for dirpath, dirnames, filenames in os.walk(root):
        full_dir = os.path.abspath(dirpath)
        # apply directory excludes
        if any(fnmatch.fnmatch(full_dir, pat) for pat in exclude_patterns):
            continue
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if any(fnmatch.fnmatch(p, pat) for pat in exclude_patterns):
                continue
            if all_files:
                if is_text_file(p):
                    yield p
            else:
                if os.path.splitext(fn)[1].lower() in DEFAULT_EXTS and is_text_file(p):
                    yield p



# -------------------- Results + Output --------------------

@dataclass
class ScanResult:
    findings: List[Finding]


def run_scan(path: str, exclude_globs: List[str], all_files: bool = False) -> ScanResult:
    # Gather Python files first
    py_files: List[str] = []
    if os.path.isdir(path):
        py_files = iter_py_files(path, exclude_globs)
    elif os.path.isfile(path) and path.endswith(".py"):
        py_files = [path]
    else:
        # If not a dir and not a .py file, but all_files is True, treat it as generic text
        if all_files and os.path.isfile(path):
            py_files = []
        else:
            return ScanResult(findings=[])
    # Scan Python files with all rules
    findings: List[Finding] = []
    seen = set()  # de-dup fingerprints
    for f in py_files:
        code = read_file(f)
        root = safe_parse_ast(code)
        for rule in ALL_RULES:
            for ff in rule.check(f, code, root):
                fp = (ff.file, ff.line, ff.code, ff.message.strip())
                if fp not in seen:
                    seen.add(fp)
                    findings.append(ff)
    # Optionally scan all other text files with regex-only rules (hardcoded secrets)
    if all_files and os.path.isdir(path):
        root_path = Path(path)
        # Only apply HardcodedCredentialRule over non-.py text files
        regex_rules = [r for r in ALL_RULES if isinstance(r, HardcodedCredentialRule)]
        for fp in iter_all_text_files(root_path, exclude_globs):
            if fp.suffix == '.py':
                continue
            code = read_file(str(fp))
            for rule in regex_rules:
                for ff in rule.check(str(fp), code, None):
                    fpkey = (ff.file, ff.line, ff.code, ff.message.strip())
                    if fpkey not in seen:
                        seen.add(fpkey)
                        findings.append(ff)
    return ScanResult(findings=findings)


def to_text(results: ScanResult) -> str:
    if not results.findings:
        return "No findings"
    parts = []
    sev_counts = {"CRITICAL":0, "HIGH":0, "MEDIUM":0, "LOW":0}
    for f in results.findings:
        parts.append(f"[{f.severity}] {f.rule_id} {f.title}\n  {f.file}:{f.line}:{f.column}\n  {f.snippet}")
        sev_counts[f.severity.upper()] = sev_counts.get(f.severity.upper(), 0) + 1
    parts.append("\nSummary: " + ", ".join(f"{k}={v}" for k,v in sev_counts.items()))
    return "\n\n".join(parts)

def to_json(results: ScanResult) -> str:
    return json.dumps({"findings": [asdict(f) for f in results.findings]}, indent=2)

def severity_to_level(sev: str) -> str:
    s = sev.upper()
    if s in {"CRITICAL", "HIGH"}:
        return "error"
    if s == "MEDIUM":
        return "warning"
    return "note"

def to_sarif(results: ScanResult) -> str:
    rules_meta = []
    for r in ALL_RULES:
        rules_meta.append({
            "id": r.id,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "properties": {"tags": r.tags, "severity": r.severity},
        })
    sarif_results = []
    for f in results.findings:
        sarif_results.append({
            "ruleId": f.rule_id,
            "level": severity_to_level(f.severity),
            "message": {"text": f.title + ": " + f.description},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line, "startColumn": f.column}
                }
            }]
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Secure Code Scanner",
                    "rules": rules_meta
                }
            },
            "results": sarif_results
        }]
    }
    return json.dumps(sarif, indent=2)

def fingerprint(f: Finding) -> str:
    h = hashlib.sha256()
    key = f"{f.rule_id}|{f.file}|{f.line}|{f.snippet}".encode("utf-8", "ignore")
    h.update(key)
    return h.hexdigest()

def apply_baseline(results: ScanResult, baseline_path: Optional[str]) -> ScanResult:
    if not baseline_path or not os.path.isfile(baseline_path):
        return results
    try:
        data = json.loads(read_file(baseline_path))
        bl = set(data.get("fingerprints", []))
    except Exception:
        return results
    filtered = [f for f in results.findings if fingerprint(f) not in bl]
    return ScanResult(findings=filtered)

def write_baseline(results: ScanResult, baseline_path: str) -> None:
    ensure_parent_dir(baseline_path)
    fps = [fingerprint(f) for f in results.findings]
    payload = {"fingerprints": sorted(set(fps))}
    with open(baseline_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

# -------------------- CLI --------------------

def main(argv=None):
    import argparse, os, json

    parser = argparse.ArgumentParser(
        description="Secure Code Scanner (Python)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument("--all-files", action="store_true", help="Scan any text file regardless of extension")

    # Positional path (shorter usage)
    parser.add_argument("path", nargs="?", default=".", help="Directory or file to scan")

    # Output format
    parser.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text",
                        help="Output format")

    # Exclusions
    parser.add_argument("-x", "--exclude-glob", default="",
                        help="Comma-separated patterns to exclude (e.g., '*/venv/*,*/.git/*')")
    parser.add_argument("--no-default-excludes", action="store_true",
                        help="Disable built-in excludes (venv, site-packages, .git, node_modules, etc.)")

    # Ignore file handling
    parser.add_argument("--ignore-file", default=".seccodescanignore",
                        help="Ignore file name or path (gitignore-like globs). Used automatically if found.")
    parser.add_argument("--no-ignore", action="store_true",
                        help="Do not load any ignore file")

    # Baseline
    parser.add_argument("-b", "--baseline", default=None,
                        help="Path to baseline file (JSON fingerprints)")
    parser.add_argument("-w", "--write-baseline", default=None,
                        help="Write current findings to baseline file and exit 0")

    # Fail-on threshold
    parser.add_argument("--fail-on", choices=["none","low","medium","high","critical"],
                        default="none", help="Exit non-zero if findings at or above threshold exist")

    args = parser.parse_args(argv)

    # Validate path early
    if not os.path.exists(args.path):
        print(f"ERROR: The path '{args.path}' does not exist or cannot be accessed.", flush=True)
        return 1

    # ---- Build exclude list ----
    default_excludes = [
        "*/.git/*", "*/.hg/*", "*/.svn/*",
        "*/.venv/*", "*/venv/*", "*/env/*", "*/.tox/*",
        "*/__pycache__/*", "*/.pytest_cache/*",
        "*/site-packages/*", "*/dist/*", "*/build/*",
        "*/node_modules/*",
    ]
    exclude = []
    if not args.no_default_excludes:
        exclude.extend(default_excludes)

    if args.exclude_glob:
        exclude.extend([p.strip() for p in args.exclude_glob.split(",") if p.strip()])

    # ---- Load ignore file automatically (unless disabled) ----
    root_for_ignore = args.path if os.path.isdir(args.path) else (os.path.dirname(args.path) or ".")
    if not args.no_ignore:
        # If --ignore-file is a filename, look for it under root; if it’s a path, use as-is.
        ignore_path = args.ignore_file
        if not os.path.isabs(ignore_path):
            candidate = os.path.join(root_for_ignore, ignore_path)
            if os.path.exists(candidate):
                ignore_path = candidate
            else:
                ignore_path = None  # not present; that's fine
        if ignore_path:
            exclude += load_ignore_file(root_for_ignore, ignore_path)

    # ---- Run scan ----
    res = run_scan(args.path, exclude, all_files=args.all_files)

    # ---- Write baseline (and exit 0) ----
    if args.write_baseline:
        write_baseline(res, args.write_baseline)
        if args.format == "text":
            print(f"Wrote baseline with {len(res.findings)} findings -> {args.write_baseline}")
        elif args.format == "json":
            print(json.dumps({"baseline_written": args.write_baseline, "count": len(res.findings)}, indent=2))
        else:
            print(to_sarif(res))
        return 0

    # ---- Apply baseline suppression before output ----
    res = apply_baseline(res, args.baseline)

    # ---- Output ----
    if args.format == "json":
        print(to_json(res))
    elif args.format == "sarif":
        print(to_sarif(res))
    else:
        print(to_text(res))

    # ---- Fail-on threshold AFTER output ----
    thresh_map = {"none": -1, "low": 1, "medium": 2, "high": 3, "critical": 4}
    threshold = thresh_map[args.fail_on]
    if threshold >= 0:
        worst = max((severity_rank(f.severity) for f in res.findings), default=0)
        if worst >= threshold and res.findings:
            return 1

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
