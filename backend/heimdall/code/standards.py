"""Standards mapping for code findings: CWE -> OWASP Top 10 2021, OWASP LLM Top 10 2025,
default CVSS v3.1 vectors, and severity bands.

Scores are always computed from a vector by the `cvss` library, never written by a model.
Default vectors are worst-case-if-reachable estimates per weakness class and are labelled
`cvss_basis="default_for_cwe"` in reports; LLM triage may replace the vector (validated),
which is then labelled `triaged`. Reachability is not verified by static analysis.
"""

from __future__ import annotations

from cvss import CVSS3

from ..contracts import Severity

OWASP_2021_NAMES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

OWASP_LLM_2025_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

_OWASP_BY_CWE: dict[str, list[int]] = {
    "A01:2021": [22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497,
                 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275],
    "A02:2021": [261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338,
                 340, 347, 523, 720, 757, 759, 760, 780, 818, 916],
    "A03:2021": [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138,
                 184, 470, 471, 564, 610, 643, 644, 652, 917, 1427],
    "A04:2021": [73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451,
                 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927,
                 1021, 1173],
    "A05:2021": [2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174,
                 489, 215],
    "A06:2021": [937, 1035, 1104, 1395],
    "A07:2021": [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640,
                 798, 940, 1216],
    "A08:2021": [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    "A09:2021": [117, 223, 532, 778],
    "A10:2021": [918],
}
CWE_TO_OWASP: dict[int, str] = {cwe: cat for cat, cwes in _OWASP_BY_CWE.items() for cwe in cwes}

# Worst-case-if-reachable base vectors per weakness class.
_V = "CVSS:3.1/"
DEFAULT_VECTORS: dict[int, str] = {
    **dict.fromkeys([77, 78, 94, 95, 502], _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    89: _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    **dict.fromkeys([22, 23, 798, 259, 321], _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    918: _V + "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
    295: _V + "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    79: _V + "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    **dict.fromkeys([326, 327, 328, 330, 338, 916], _V + "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    611: _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
    862: _V + "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    250: _V + "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    1427: _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    **dict.fromkeys([489, 215, 209, 532], _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    377: _V + "AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
    703: _V + "AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L",
    1395: _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",  # vulnerable dependency without an advisory score
    494: _V + "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unverified download (e.g. unpinned AI model)
    605: _V + "AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
}

# Packages whose vulnerabilities also belong to the LLM application supply chain (OWASP LLM03).
AI_PACKAGES = {"langchain", "langchain-core", "langchain-community", "langchain-openai", "langgraph", "openai",
               "anthropic", "llama-index", "llama_index", "transformers", "torch", "tensorflow", "sentence-transformers",
               "huggingface-hub", "vllm", "ollama", "chromadb", "faiss-cpu", "pinecone-client", "gradio", "streamlit",
               "tiktoken", "litellm", "guidance", "semantic-kernel", "haystack-ai", "keras", "onnx", "mlflow"}
FALLBACK_VECTOR = _V + "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


# Tools label the same weakness with different CWEs (bandit: eval() is CWE-78; the AI rule: CWE-95).
WEAKNESS_FAMILIES: list[set[str]] = [
    {"CWE-77", "CWE-78", "CWE-94", "CWE-95"},  # code / command execution
    {"CWE-798", "CWE-259", "CWE-321", "CWE-522"},  # hard-coded credentials
    {"CWE-326", "CWE-327", "CWE-328", "CWE-916"},  # weak cryptography / hashing
    {"CWE-22", "CWE-23", "CWE-73"},  # path traversal
    {"CWE-250", "CWE-862", "CWE-863"},  # excessive privilege / missing authorization
    {"CWE-489", "CWE-215"},  # debug mode
]


def same_weakness(a: str, b: str) -> bool:
    return a == b or any(a in fam and b in fam for fam in WEAKNESS_FAMILIES)


def cwe_number(cwe_id: str) -> int:
    return int(cwe_id.split("-")[1])


def owasp_for(cwe_id: str) -> list[str]:
    cat = CWE_TO_OWASP.get(cwe_number(cwe_id))
    return [cat] if cat else []


def default_vector(cwe_id: str) -> str:
    return DEFAULT_VECTORS.get(cwe_number(cwe_id), FALLBACK_VECTOR)


def cvss_score(vector: str) -> float:
    return float(CVSS3(vector).base_score)


def severity_for(score: float) -> Severity:
    """CVSS v3.x qualitative severity rating scale."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO
