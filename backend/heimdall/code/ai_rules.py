"""Static rules for AI-agent code (OWASP LLM Top 10 2025), using Python's AST.

AI001  LLM output reaches a dangerous sink (eval/exec, shell, SQL, deserialization)  -> LLM05
AI002  A tool exposed to an LLM performs a high-impact operation                      -> LLM06
AI003  Non-constant text is formatted into a system prompt                             -> LLM01

Taint tracking is intra-function and order-based: a name assigned from an LLM call (or from
an expression using a tainted name) is tainted; a sink call whose arguments use a tainted name
is reported. This is a heuristic: it will miss cross-function flows and can over-report.
Every result is a HYPOTHESIS for triage, never proof.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

LLM_METHODS = {"invoke", "ainvoke", "predict", "apredict", "generate", "agenerate", "run", "arun", "stream",
               "generate_content", "complete", "chat"}
LLM_DOTTED_SUFFIXES = ("chat.completions.create", "completions.create", "messages.create", "responses.create")
LLM_RECEIVER_HINTS = ("llm", "chat", "model", "client", "agent", "chain", "openai", "anthropic", "gemini", "ollama")

SINKS: dict[str, tuple[str, str]] = {  # dotted call -> (CWE, label)
    "eval": ("CWE-95", "eval"), "exec": ("CWE-95", "exec"), "compile": ("CWE-94", "compile"),
    "os.system": ("CWE-78", "os.system"), "os.popen": ("CWE-78", "os.popen"),
    "subprocess.run": ("CWE-78", "subprocess"), "subprocess.call": ("CWE-78", "subprocess"),
    "subprocess.Popen": ("CWE-78", "subprocess"), "subprocess.check_output": ("CWE-78", "subprocess"),
    "subprocess.check_call": ("CWE-78", "subprocess"),
    "pickle.loads": ("CWE-502", "pickle.loads"), "yaml.load": ("CWE-502", "yaml.load"),
}
SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
HIGH_IMPACT = set(SINKS) | {"shutil.rmtree", "os.remove", "os.unlink", "requests.post", "requests.put",
                            "requests.delete", "httpx.post", "httpx.put", "httpx.delete"}
TOOL_DECORATORS = {"tool", "function_tool", "kernel_function", "ai_function"}
SYSTEM_PROMPT_CALLS = {"SystemMessage", "SystemMessagePromptTemplate"}


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    line: int
    end_line: int
    cwe: str
    owasp_llm: str
    title: str
    detail: str
    confidence: int


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


def is_llm_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = dotted(node.func)
    if name.endswith(LLM_DOTTED_SUFFIXES):
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr in LLM_METHODS:
        receiver = dotted(node.func.value).lower()
        return any(h in receiver for h in LLM_RECEIVER_HINTS)
    return False


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _contains_llm_call(node: ast.AST) -> bool:
    return any(is_llm_call(n) for n in ast.walk(node))


def _sink(call: ast.Call) -> tuple[str, str] | None:
    name = dotted(call.func)
    if name in SINKS:
        return SINKS[name]
    if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS:
        return "CWE-89", f"{call.func.attr} (SQL)"
    return None


def _function_hits(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[RuleHit]:
    hits: list[RuleHit] = []
    tainted: set[str] = set()
    nodes = sorted((n for n in ast.walk(fn) if hasattr(n, "lineno")), key=lambda n: (n.lineno, n.col_offset))
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if _contains_llm_call(node.value) or _names(node.value) & tainted:
                for t in targets:
                    tainted |= _names(t)
        elif isinstance(node, (ast.For, ast.AsyncFor)) and (_contains_llm_call(node.iter) or _names(node.iter) & tainted):
            tainted |= _names(node.target)
        elif isinstance(node, ast.Call):
            sink = _sink(node)
            if sink is None:
                continue
            args = [*node.args, *(k.value for k in node.keywords)]
            if any(_contains_llm_call(a) or _names(a) & tainted for a in args):
                cwe, label = sink
                hits.append(RuleHit(
                    "AI001-llm-output-to-sink", node.lineno, getattr(node, "end_lineno", node.lineno), cwe, "LLM05",
                    f"LLM output flows into {label}",
                    f"Model output reaches {label} in {fn.name}() without validation. A prompt-injected or "
                    f"hallucinated response could run code, commands or queries.", 7))
    return hits


def _tool_hits(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[RuleHit]:
    decorators = {dotted(d).split(".")[-1] for d in fn.decorator_list}
    if not decorators & TOOL_DECORATORS:
        return []
    impactful = sorted({dotted(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)
                        and (dotted(n.func) in HIGH_IMPACT
                             or (isinstance(n.func, ast.Attribute) and n.func.attr in SQL_METHODS))})
    if not impactful:
        return []
    return [RuleHit(
        "AI002-tool-high-impact", fn.lineno, fn.lineno, "CWE-250", "LLM06",
        f"LLM tool '{fn.name}' can perform high-impact operations",
        f"Tool {fn.name}() is callable by the model and uses {', '.join(impactful)}. Without an external "
        f"authorization or policy check, the model's choices become the access control.", 5)]


def _system_prompt_hits(tree: ast.AST) -> list[RuleHit]:
    hits = []
    for node in ast.walk(tree):
        candidates: list[ast.AST] = []
        if isinstance(node, ast.Call) and dotted(node.func).split(".")[-1] in SYSTEM_PROMPT_CALLS:
            candidates = [*node.args, *(k.value for k in node.keywords if k.arg in ("content", "template"))]
        elif isinstance(node, ast.Dict):
            pairs = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            role = pairs.get("role")
            if isinstance(role, ast.Constant) and role.value == "system" and "content" in pairs:
                candidates = [pairs["content"]]
        for c in candidates:
            dynamic = isinstance(c, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in c.values)
            dynamic |= isinstance(c, ast.BinOp) and bool(_names(c))
            dynamic |= isinstance(c, ast.Call) and dotted(c.func).endswith("format")
            if dynamic:
                hits.append(RuleHit(
                    "AI003-dynamic-system-prompt", c.lineno, getattr(c, "end_lineno", c.lineno), "CWE-1427", "LLM01",
                    "Variable text is formatted into the system prompt",
                    "Interpolating data into the system prompt lets that data compete with your instructions. "
                    "Keep untrusted text in user/tool messages and enforce rules outside the model.", 4))
    return hits


def scan_source(source: str) -> list[RuleHit]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    hits: list[RuleHit] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            hits += _function_hits(node) + _tool_hits(node)
    hits += _system_prompt_hits(tree)
    unique = {(h.rule_id, h.line, h.cwe): h for h in hits}  # nested functions are walked twice
    return sorted(unique.values(), key=lambda h: (h.line, h.rule_id))
