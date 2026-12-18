"""Static rules for AI-agent code (OWASP LLM Top 10 2025), using Python's AST.

AI001  LLM output reaches a dangerous sink (eval/exec, shell, SQL, deserialization)  -> LLM05
AI002  A tool exposed to an LLM performs a high-impact operation                      -> LLM06
AI003  Non-constant text is formatted into a system prompt                             -> LLM01
AI004  Instructions and interpolated data share one prompt sent to a model (no delimiters) -> LLM01
WEB001 In a web service, an HTTP request whose host comes from a variable (possible SSRF, incl. stored
       addresses registered through an API, e.g. CVE-2024-10044 in FastChat)            -> CWE-918

Taint tracking is intra-function and order-based: a name assigned from an LLM call (or from
an expression using a tainted name) is tainted; a sink call whose arguments use a tainted name
is reported. This is a heuristic: it will miss cross-function flows and can over-report.
Every result is a HYPOTHESIS for triage, never proof.
"""

from __future__ import annotations

import ast
import re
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


INSTRUCTION_CUES = re.compile(
    r"\b(you are|you must|act as|respond|reply|return|output|instructions?|do not|don't|never|always|json|"
    r"analy[sz]e|summari[sz]e|classify|extract|adjust)\b", re.I)
# Clear data boundaries are the recommended mitigation: such templates are not reported.
DELIMITER_CUES = re.compile(r"<\s*/?\s*[a-z_]*(data|untrusted|article|document|context|input|text|news)[a-z_]*\s*>|```|<<<|>>>|"
                            r"\bBEGIN [A-Z ]+\b|\bEND [A-Z ]+\b", re.I)
LLM_CALL_HINTS = ("llm", "chat", "complet", "generate", "invoke", "prompt", "ask_model", "query_model")
MIN_TEMPLATE_TEXT = 60


def _template_info(node: ast.AST) -> tuple[str, list[str]] | None:
    """(constant text, interpolated expressions) for an f-string or "...".format(...) with interpolation."""
    if isinstance(node, ast.JoinedStr):
        text = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        names = [ast.unparse(v.value) for v in node.values if isinstance(v, ast.FormattedValue)]
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
          and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
        text = node.func.value.value
        names = [ast.unparse(a) for a in node.args] + [k.arg or "**" for k in node.keywords]
    else:
        return None
    return (text, names) if names else None


def _is_prompt_template(node: ast.AST) -> tuple[str, list[str]] | None:
    info = _template_info(node)
    if info is None:
        return None
    text, names = info
    if len(text) < MIN_TEMPLATE_TEXT or not INSTRUCTION_CUES.search(text) or DELIMITER_CUES.search(text):
        return None
    return info


def _llm_bound_expressions(fn: ast.AST) -> list[ast.AST]:
    """Expressions that reach a model: non-system message `content` values and arguments of LLM-style calls."""
    out: list[ast.AST] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Dict):
            pairs = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            role = pairs.get("role")
            if "content" in pairs and not (isinstance(role, ast.Constant) and role.value == "system"):
                out.append(pairs["content"])
        elif isinstance(node, ast.Call):
            name = dotted(node.func).split(".")[-1].lower()
            if is_llm_call(node) or any(h in name for h in LLM_CALL_HINTS):
                if name in SYSTEM_PROMPT_CALLS_LOWER:
                    continue
                out += [*node.args, *(k.value for k in node.keywords)]
    return out


SYSTEM_PROMPT_CALLS_LOWER = {n.lower() for n in SYSTEM_PROMPT_CALLS}


def _mixed_prompt_hits(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[RuleHit]:
    templates: dict[str, tuple[int, int, tuple[str, ...]]] = {}  # variable -> (line, end, interpolations)
    inline: list[tuple[ast.AST, list[str]]] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            info = _is_prompt_template(node.value)
            if info:
                templates[node.targets[0].id] = (node.value.lineno, getattr(node.value, "end_lineno", node.lineno),
                                                 tuple(info[1]))
    hits, reported = [], set()
    for expr in _llm_bound_expressions(fn):
        used = {n.id for n in ast.walk(expr) if isinstance(n, ast.Name)} & set(templates)
        for var in used:
            reported.add(templates[var])
        for sub in ast.walk(expr):
            info = _is_prompt_template(sub)
            if info:
                inline.append((sub, info[1]))
    found = list(reported) + [(n.lineno, getattr(n, "end_lineno", n.lineno), names) for n, names in inline]
    for line, end, names in found:
        shown = ", ".join(dict.fromkeys(names))[:120]
        hits.append(RuleHit(
            "AI004-untrusted-data-in-prompt", line, end, "CWE-1427", "LLM01",
            "Data is interpolated into an instruction prompt without delimiters",
            f"{fn.name}() sends one prompt that mixes instructions with interpolated values ({shown}). If any of "
            f"them carries external text (news, documents, user input, tool output), it can override the "
            f"instructions (indirect prompt injection). Wrap such data in clear delimiters, tell the model to treat "
            f"it as data only, and keep enforcing limits outside the model.", 4))
    return hits


ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "route", "websocket", "api_route"}
ROUTE_OWNERS = ("app", "router", "bp", "blueprint", "api")
HTTP_MODULES = ("requests", "httpx")
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "request", "stream", "head"}
FIXED_BASE = re.compile(r"(base_url|api_base|endpoint|settings|config)", re.I)  # configured, not request-driven
CONSTANT = re.compile(r"^[A-Z][A-Z0-9_]*$")  # case-sensitive on purpose: ALL_CAPS module constants


def _defines_web_routes(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                parts = dotted(d).split(".")
                if len(parts) >= 2 and parts[-1] in ROUTE_METHODS and parts[0].lower().startswith(ROUTE_OWNERS):
                    return True
    return False


def _variable_host(url: ast.AST) -> str | None:
    """Name of the variable that decides the host, or None if the host is fixed."""
    if isinstance(url, ast.BinOp) and isinstance(url.op, ast.Add):
        base = url.left
        while isinstance(base, ast.BinOp) and isinstance(base.op, ast.Add):
            base = base.left
    elif isinstance(url, ast.JoinedStr) and url.values and isinstance(url.values[0], ast.FormattedValue):
        base = url.values[0].value
    elif isinstance(url, ast.Name):
        base = url
    else:
        return None
    if not isinstance(base, (ast.Name, ast.Attribute, ast.Subscript)):
        return None
    text = ast.unparse(base)
    leaf = text.split(".")[-1]
    return None if FIXED_BASE.search(text) or CONSTANT.match(leaf) else text


def _ssrf_hits(tree: ast.AST) -> list[RuleHit]:
    if not _defines_web_routes(tree):
        return []
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        receiver = dotted(node.func.value).split(".")[0].lower()
        if node.func.attr not in HTTP_VERBS or receiver not in HTTP_MODULES:
            continue
        url = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "url"), None)
        host = _variable_host(url) if url is not None else None
        if host:
            hits.append(RuleHit(
                "WEB001-request-to-variable-host", node.lineno, getattr(node, "end_lineno", node.lineno), "CWE-918",
                "", "Server sends requests to an address held in a variable",
                f"This web service calls {dotted(node.func)}() on an address taken from `{host}`. If that address can "
                f"come from a request (directly or stored earlier, e.g. a registered worker or webhook URL), "
                f"attackers can make the server reach internal systems (SSRF). Allow-list destinations.", 4))
    return hits


def scan_source(source: str) -> list[RuleHit]:
    import warnings

    try:
        with warnings.catch_warnings():  # the scanned code's own SyntaxWarnings (e.g. "\d") are not our output
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
    except SyntaxError:
        return []
    hits: list[RuleHit] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            hits += _function_hits(node) + _tool_hits(node) + _mixed_prompt_hits(node)
    hits += _system_prompt_hits(tree) + _ssrf_hits(tree)
    unique = {(h.rule_id, h.line, h.cwe): h for h in hits}  # nested functions are walked twice
    return sorted(unique.values(), key=lambda h: (h.line, h.rule_id))
