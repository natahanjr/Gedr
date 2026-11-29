"""
Scanner Manager: orchestrates the whole scan pipeline.

Responsibilities:
  - Detect programming language from file extensions.
  - Dispatch files to the correct language scanner.
  - Merge heuristic + external tool findings.
  - Run the risk engine: severity classification and security score.
  - Persist results through the SQLite manager.

Design decision: the heuristic layer always runs (zero external
dependencies), while external tools (Bandit, Semgrep, Clang, SpotBugs,
PMD) are probed on PATH and only invoked when present - keeping the
system light on a 12GB RAM laptop.
"""
import os
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from database.sqlite_manager import PostgresManager
from scanners.cpp_scanner import CppScanner
from scanners.java_scanner import JavaScanner
from scanners.python_scanner import PythonScanner
from scanners.web_scanner import WebScanner
from scanners.dependency_scanner import DependencyScanner
from backend.custom_rule_engine import CustomRuleEngine
from backend.taint_analyzer import TaintAnalyzer
from scanners.generic_scanner import GENERIC_SCANNERS
from scanner_connectors import get_registry, ScanResult as ConnectorScanResult

# Optional external scanner connectors (OpenVAS, Nmap, Nessus, Custom)
CONNECTOR_CONFIGS: dict[str, dict] = {
    "openvas": {
        "host": os.getenv("OPENVAS_HOST", "localhost"),
        "port": int(os.getenv("OPENVAS_PORT", "9390")),
        "username": os.getenv("OPENVAS_USERNAME", ""),
        "password": os.getenv("OPENVAS_PASSWORD", ""),
    },
    "nmap": {},
    "nessus": {
        "url": os.getenv("NESSUS_URL", ""),
        "api_key": os.getenv("NESSUS_API_KEY", ""),
        "secret_key": os.getenv("NESSUS_SECRET_KEY", ""),
    },
    "custom": {
        "command": os.getenv("CCI_CUSTOM_SCANNER_CMD", ""),
        "output_format": os.getenv("CCI_CUSTOM_SCANNER_FORMAT", "text"),
    },
}

LANGUAGE_EXTENSIONS = {
    "python": {".py", ".pyw", ".pyi"},
    "java": {".java"},
    "cpp": {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"},
    "web": {".php", ".phtml", ".js", ".jsx", ".ts", ".mjs", ".html", ".htm", ".xhtml", ".css"},
    # Additional languages (generic heuristic scanners)
    "go": {".go"},
    "ruby": {".rb", ".erb", ".rake", ".gemspec"},
    "rust": {".rs"},
    "csharp": {".cs"},
    "kotlin": {".kt", ".kts"},
    "swift": {".swift"},
    "shell": {".sh", ".bash", ".zsh", ".bashrc", ".bash_profile"},
    "sql": {".sql"},
}

# Directories never worth scanning: vendored deps, build output, VCS.
# Stored lowercase; comparison is case-insensitive so on Windows a folder
# named ".GIT" or "__PYCACHE__" is still skipped.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache",
    "node_modules", "bower_components", ".venv", "venv", "env", "site-packages",
    "dist", "build", "target", ".gradle", ".idea", ".vscode", ".next", ".nuxt",
    "coverage", "htmlcov", ".tox", ".nox", "vendor",
}

# Heuristic scanners can't parse CSS well for these, but our rules handle it.

SCANNER_INSTANCES = {
    "python": PythonScanner(),
    "java": JavaScanner(),
    "cpp": CppScanner(),
    "web": WebScanner(),
    **GENERIC_SCANNERS,  # go, ruby, rust, csharp, kotlin, swift, shell, sql
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # skip minified bundles / binaries


def detect_language(filename: str) -> str | None:
    ext = Path(filename).suffix.lower()
    for lang, exts in LANGUAGE_EXTENSIONS.items():
        if ext in exts:
            return lang
    return None


VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")


def severity_breakdown(findings: list[dict]) -> dict[str, int]:
    """Count findings by severity, treating unknown values as Low.

    Custom rules and external tools can emit arbitrary severity strings;
    callers must not crash on them after findings were already persisted.
    """
    counts = {severity: 0 for severity in VALID_SEVERITIES}
    for finding in findings:
        severity = finding.get("severity", "Low")
        if severity not in counts:
            severity = "Low"
        counts[severity] += 1
    return counts


def finding_score(finding: dict) -> int:
    """Return a numeric severity score, tolerating malformed values."""
    try:
        return int(finding.get("severity_score", 0) or 0)
    except (TypeError, ValueError):
        return 0


class RiskEngine:
    """Maps findings to severities and computes the project security score.

    Score model: 100 - sum(weighted finding penalties), floored at 0.
    Critical=30, High=15, Medium=6, Low=2. The formula is deliberately
    transparent so thesis reviewers can reproduce the math.
    """

    PENALTY = {"Critical": 30, "High": 15, "Medium": 6, "Low": 2}

    @staticmethod
    def classify(score: int) -> str:
        if score >= 9:
            return "Critical"
        if score >= 7:
            return "High"
        if score >= 4:
            return "Medium"
        return "Low"

    def compute_security_score(self, findings: list[dict], total_files: int) -> int:
        if not findings:
            return 100
        penalty = sum(self.PENALTY.get(f.get("severity", "Low"), 2) for f in findings)
        # Scale penalty by project size so a single issue is not unfairly
        # graded against a large codebase. The scale must never exceed 1.0:
        # 10.0 / total_files is > 1 for projects with 2-9 files, which would
        # multiply the penalty and make identical findings grade differently
        # depending on project size.
        scale = 1.0 if total_files <= 1 else min(1.0, max(0.4, 10.0 / total_files))
        return max(0, 100 - round(penalty * scale))

    def grade(self, score: int) -> str:
        if score >= 90:
            return "A+ (Secure)"
        if score >= 80:
            return "A (Good)"
        if score >= 70:
            return "B (Acceptable)"
        if score >= 50:
            return "C (At Risk)"
        if score >= 30:
            return "D (High Risk)"
        return "F (Critical)"


class ScannerManager:
    def __init__(self, db: PostgresManager | None = None):
        self.db = db or PostgresManager()
        self.risk = RiskEngine()
        self._lock = threading.Lock()
        self.custom_rules = CustomRuleEngine()
        self.taint_analyzer = TaintAnalyzer()
        self.connector_registry = get_registry()

    # ------------------------------------------------------------------
    def run_connector(self, connector_name: str, target: str) -> ConnectorScanResult:
        """Run an external scanner connector by name."""
        inst = self.connector_registry.get_instance(connector_name, CONNECTOR_CONFIGS.get(connector_name))
        if not inst:
            return ConnectorScanResult(
                scanner_name=connector_name, success=False,
                findings=[], error=f"Unknown connector: {connector_name}",
            )
        return inst.scan(target)

    # ------------------------------------------------------------------
    def list_connectors(self) -> list[dict]:
        """List all registered connectors with availability status."""
        out = []
        for info in self.connector_registry.list_available():
            cfg = CONNECTOR_CONFIGS.get(info["name"], {})
            configured = bool(cfg.get("command") or cfg.get("url") or cfg.get("api_key"))
            out.append({**info, "configured": configured})
        return out

    # ------------------------------------------------------------------
    def collect_files(self, source: Path) -> list[Path]:
        files = []
        for root, dirs, names in source.walk():
            # Case-insensitive skip so ".GIT" / "__PYCACHE__" are also pruned
            # on Windows / macOS-default filesystems.
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
            for name in names:
                p = Path(root) / name
                # Never scan through symlinks: a link inside the scanned
                # tree could point at any readable file on the system.
                if p.is_symlink():
                    continue
                if detect_language(name):
                    files.append(p)
        return files

    def scan_path(self, source: Path, use_ai: bool = True, max_findings: int = 500,
                  owner_id: str = "") -> dict:
        """Run a full scan over a directory (or single file) and persist it.

        When ``source`` is a single file, only that file is scanned —
        the containing directory is NOT walked.
        """
        source = Path(source)
        if source.is_file():
            if not detect_language(source.name):
                raise ValueError(f"Unsupported file type: {source.suffix}")
            scan_root = source.parent
            files = [source]
            project_name = source.name
        else:
            scan_root = source
            files = self.collect_files(source)
            project_name = source.name

        language = self._dominant_language(files) or "unknown"

        project_id = self.db.create_project(project_name, language, str(scan_root), owner_id)
        scan_id = self.db.create_scan(project_id)

        findings: list[dict] = []
        with self._lock:

            def _scan_file(f: Path):
                rel = str(f.relative_to(scan_root))
                lang = detect_language(f.name)
                if lang is None:
                    return []
                try:
                    if f.stat().st_size > MAX_FILE_BYTES:
                        return []
                    text = f.read_text(encoding="utf-8", errors="replace")
                    return SCANNER_INSTANCES[lang].scan_text(rel, text)
                except OSError:
                    return []

            with ThreadPoolExecutor(max_workers=4) as pool:
                for chunk in pool.map(_scan_file, files, chunksize=8):
                    findings.extend(chunk)
            
            # Run Custom User-Defined Rules
            for f in files:
                try:
                    text = f.read_text(encoding="utf-8", errors="replace")
                    findings.extend(self.custom_rules.scan_file(f, text))
                    
                    # Run Taint Analysis
                    lang = detect_language(f.name)
                    if lang:
                        findings.extend(self.taint_analyzer.analyze_file(f, text, lang))
                except OSError:
                    pass

            # External tools (best effort, only if installed)
            findings.extend(self._run_external_tools(scan_root, language))
            
            # Dependency vulnerability scanning
            try:
                dep_scanner = DependencyScanner()
                findings.extend(dep_scanner.scan_path(scan_root))
            except Exception:
                pass

        findings = _dedupe_all(findings)
        findings.sort(key=finding_score, reverse=True)
        findings = findings[:max_findings]

        finding_ids = self.db.insert_findings(scan_id, findings)

        score = self.risk.compute_security_score(findings, len(files))
        summary = self._build_summary(findings, score)
        self.db.finish_scan(scan_id, len(files), score, bool(use_ai), summary)

        return {
            "scan_id": scan_id,
            "project_id": project_id,
            "score": score,
            "grade": self.risk.grade(score),
            "files_scanned": len(files),
            "findings": findings,
            "finding_ids": finding_ids,
            "summary": summary,
            "ai_enabled": use_ai,
        }

    # ------------------------------------------------------------------
    def _run_external_tools(self, source: Path, language: str) -> list[dict]:
        out = []
        try:
            if language == "python":
                if shutil.which("bandit"):
                    out += SCANNER_INSTANCES["python"].run_bandit(source)
                if shutil.which("semgrep"):
                    out += SCANNER_INSTANCES["python"].run_semgrep(source)
            elif language == "java":
                if shutil.which("spotbugs"):
                    out += SCANNER_INSTANCES["java"].run_spotbugs(source)
                if shutil.which("pmd"):
                    out += SCANNER_INSTANCES["java"].run_pmd(source)
            elif language == "cpp":
                if shutil.which("clang"):
                    out += SCANNER_INSTANCES["cpp"].run_clang_analyzer(source)
            elif language == "web":
                if shutil.which("semgrep"):
                    out += SCANNER_INSTANCES["web"].run_semgrep(source)
        except Exception:
            # External tools must never break the core scan.
            pass
        return out

    @staticmethod
    def _dominant_language(files: list[Path]) -> str:
        counts: dict[str, int] = {}
        for f in files:
            lang = detect_language(f.name)
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
        if not counts:
            return "unknown"
        return max(counts, key=counts.get)

    @staticmethod
    def _build_summary(findings: list[dict], score: int) -> str:
        if not findings:
            return f"Scan complete. No vulnerabilities detected. Security score: {score}/100."
        sev = severity_breakdown(findings)
        return (
            f"Found {len(findings)} findings: {sev['Critical']} critical, {sev['High']} high, "
            f"{sev['Medium']} medium, {sev['Low']} low. Security score: {score}/100."
        )


def _dedupe_all(findings: list[dict]) -> list[dict]:
    seen, out = set(), []
    for f in findings:
        key = (f.get("file", ""), f.get("line", 0), f.get("rule_id", ""))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
