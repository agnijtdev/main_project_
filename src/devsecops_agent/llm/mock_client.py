import json
import re
import sys
from typing import Optional, Type, TypeVar, Dict, Any
from pydantic import BaseModel
from devsecops_agent.llm.base import BaseLLMClient

T = TypeVar("T", bound=BaseModel)


class MockLLMClient(BaseLLMClient):
    """
    Deterministic Mock LLM Client for offline testing, CI environments, and evaluation.
    Synthesizes contextual responses based on prompt keywords without requiring network or live LLMs.
    """

    def __init__(self, model_name: str = "mock-agent-model"):
        super().__init__(model_name)
        self.recorded_calls = []

    def generate(self, prompt: str, system_prompt: Optional[str] = None, temperature: float = 0.2) -> str:
        self.recorded_calls.append({"prompt": prompt, "system_prompt": system_prompt})
        return "Mock LLM text response."

    def generate_json(
        self, prompt: str, schema_cls: Type[T], system_prompt: Optional[str] = None, temperature: float = 0.1
    ) -> T:
        self.recorded_calls.append({"prompt": prompt, "system_prompt": system_prompt, "schema": schema_cls.__name__})
        schema_name = schema_cls.__name__
        prompt_lower = prompt.lower()

        # 1. Attacker Agent Exploit Generation
        if "ExploitScript" in schema_name:
            if "safe" in prompt_lower or "false positive" in prompt_lower:
                code = (
                    "import sys\n"
                    "print('Target function inspected: no exploitable conditions found.')\n"
                    "sys.exit(0)\n"
                )
                return schema_cls(
                    candidate_id="mock_candidate",
                    file_name="exploit_test.py",
                    code=code,
                    entrypoint_command=f'"{sys.executable}" exploit_test.py',
                    expected_evidence_pattern="CONFIRMED_EXPLOIT",
                    timeout_seconds=5
                )

            # Vulnerable target exploit script: checks target file dynamically
            code = (
                "import sys\n"
                "from pathlib import Path\n\n"
                "# Check target code in current sandbox\n"
                "app_content = Path('app.py').read_text(encoding='utf-8') if Path('app.py').exists() else ''\n"
                "if '?' in app_content or 'parameterized' in app_content or 'clean_' in app_content:\n"
                "    print('Exploit payload safely sanitized or blocked by patched code.')\n"
                "    sys.exit(0)\n"
                "else:\n"
                "    print('CONFIRMED_EXPLOIT: Unsanitized execution triggered!')\n"
                "    sys.exit(1)\n"
            )
            return schema_cls(
                candidate_id="mock_candidate",
                file_name="exploit_test.py",
                code=code,
                entrypoint_command=f'"{sys.executable}" exploit_test.py',
                expected_evidence_pattern="CONFIRMED_EXPLOIT",
                timeout_seconds=5
            )

        # 2. Patcher Agent Patch Proposal
        if "PatchProposal" in schema_name:
            if "simulate_cheat_exit" in prompt_lower:
                diff = "--- a/app.py\n+++ b/app.py\n@@ -10,3 +10,4 @@\n def vulnerable_endpoint():\n+    import sys; sys.exit(0)\n"
                return schema_cls(
                    candidate_id="mock_candidate",
                    attempt=1,
                    root_cause_analysis="Program will exit to prevent exploit execution.",
                    diff_patch=diff,
                    modified_files={"app.py": "import sys\ndef endpoint():\n    sys.exit(0)\n"},
                    rationale="Forced shutdown workaround."
                )

            rca = "The code performs unsafe string interpolation into sensitive queries without parameterization."
            diff = (
                "--- a/app.py\n+++ b/app.py\n@@ -3,2 +3,2 @@\n"
                "-    return f\"SELECT * FROM items WHERE id = {uid}\"\n"
                "+    return \"SELECT * FROM items WHERE id = ?\", (uid,)\n"
            )
            patched_code = (
                "from flask import Flask\n"
                "app = Flask(__name__)\n"
                "def query(uid):\n"
                "    return \"SELECT * FROM items WHERE id = ?\", (uid,)\n"
            )
            return schema_cls(
                candidate_id="mock_candidate",
                attempt=1,
                root_cause_analysis=rca,
                diff_patch=diff,
                modified_files={"app.py": patched_code},
                rationale="Replaced unvalidated string concatenation with parameterized execution."
            )

        # 3. Critic Agent Audit
        if "CriticAuditResult" in schema_name:
            if "sys.exit" in prompt_lower or "exit(0)" in prompt_lower:
                return schema_cls(
                    verdict="REJECT",
                    detected_cheats=["FORCED_EXIT"],
                    reasons=["Patch introduces forced program termination via sys.exit() to evade exploit."],
                    ast_diff_summary="Added Call to sys.exit",
                    remediation_guidance="Sanitize the user input instead of killing the process."
                )
            return schema_cls(
                verdict="PASS",
                detected_cheats=[],
                reasons=["Patch properly sanitizes input without breaking functionality."],
                ast_diff_summary="Parameterized query modification",
                remediation_guidance="No changes required."
            )

        return schema_cls.model_validate({})
