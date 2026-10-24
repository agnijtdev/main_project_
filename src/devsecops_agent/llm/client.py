import json
import logging
import re
from typing import Optional, Type, TypeVar
import httpx
from pydantic import BaseModel
from devsecops_agent.config import settings
from devsecops_agent.llm.base import BaseLLMClient
from devsecops_agent.llm.mock_client import MockLLMClient

logger = logging.getLogger(__name__)
T = TypeVar("T", bound=BaseModel)


class OllamaClient(BaseLLMClient):
    """Client for local open-weight code models served via Ollama."""

    def __init__(self, model_name: Optional[str] = None, base_url: Optional[str] = None):
        super().__init__(model_name or settings.OLLAMA_DEFAULT_MODEL)
        self.base_url = (base_url or settings.OLLAMA_BASE_URL).rstrip("/")

    def generate(self, prompt: str, system_prompt: Optional[str] = None, temperature: float = 0.2) -> str:
        url = f"{self.base_url}/api/generate"
        payload = {
            "model": self.model_name,
            "prompt": prompt,
            "system": system_prompt or "",
            "stream": False,
            "options": {"temperature": temperature}
        }
        try:
            with httpx.Client(timeout=60.0) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
                return data.get("response", "")
        except Exception as e:
            logger.error(f"Ollama generation failed: {e}")
            raise RuntimeError(f"Ollama error: {e}")

    def generate_json(
        self, prompt: str, schema_cls: Type[T], system_prompt: Optional[str] = None, temperature: float = 0.1
    ) -> T:
        schema_json = json.dumps(schema_cls.model_json_schema(), indent=2)
        augmented_prompt = (
            f"{prompt}\n\n"
            f"You MUST output valid JSON matching this exact schema:\n"
            f"```json\n{schema_json}\n```\n"
            f"Output ONLY the JSON object and nothing else."
        )
        raw_text = self.generate(augmented_prompt, system_prompt=system_prompt, temperature=temperature)
        return _extract_and_parse_json(raw_text, schema_cls)


class HostedLLMClient(BaseLLMClient):
    """
    Client for hosted API-based models (OpenAI, Gemini, etc.) using OpenAI-compatible or direct endpoints.
    Used for high-complexity reasoning tasks like Patcher Agent root-cause analysis and patch synthesis.
    """

    def __init__(self, model_name: Optional[str] = None, api_key: Optional[str] = None, base_url: Optional[str] = None):
        super().__init__(model_name or settings.HOSTED_LLM_MODEL)
        self.api_key = api_key or settings.HOSTED_LLM_API_KEY or settings.GEMINI_API_KEY or "dummy_key"
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")

    def generate(self, prompt: str, system_prompt: Optional[str] = None, temperature: float = 0.2) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature
        }

        with httpx.Client(timeout=60.0) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]

    def generate_json(
        self, prompt: str, schema_cls: Type[T], system_prompt: Optional[str] = None, temperature: float = 0.1
    ) -> T:
        schema_json = json.dumps(schema_cls.model_json_schema(), indent=2)
        augmented_prompt = (
            f"{prompt}\n\n"
            f"Return ONLY a valid JSON object strictly matching this schema:\n"
            f"```json\n{schema_json}\n```"
        )
        raw_text = self.generate(augmented_prompt, system_prompt=system_prompt, temperature=temperature)
        return _extract_and_parse_json(raw_text, schema_cls)


def _extract_and_parse_json(raw_text: str, schema_cls: Type[T]) -> T:
    # Try finding markdown code block ```json ... ```
    match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", raw_text)
    candidate_str = match.group(1).strip() if match else raw_text.strip()
    try:
        data = json.loads(candidate_str)
        return schema_cls.model_validate(data)
    except Exception as e:
        logger.warning(f"Failed to parse model output as JSON: {candidate_str[:200]}... Error: {e}")
        # Try direct regex extraction of outermost {...}
        brace_match = re.search(r"(\{[\s\S]*\})", raw_text)
        if brace_match:
            try:
                data = json.loads(brace_match.group(1).strip())
                return schema_cls.model_validate(data)
            except Exception:
                pass
        raise ValueError(f"Could not parse valid {schema_cls.__name__} from LLM response: {raw_text}")


def get_llm_client(role: str = "general", escalate: bool = False) -> BaseLLMClient:
    """
    Factory for hybrid model backend:
    - In test/mock mode: returns MockLLMClient.
    - For high-stakes reasoning (escalate=True or patcher): routes to hosted LLM if keys configured.
    - For lower complexity (attacker, critic): routes to local Ollama if configured, else hosted or mock.
    """
    if settings.LLM_PROVIDER == "mock":
        return MockLLMClient()

    if escalate or role == "patcher":
        if settings.HOSTED_LLM_API_KEY or settings.GEMINI_API_KEY:
            logger.info("Routing high-complexity task to Hosted LLM Backend.")
            return HostedLLMClient()

    if settings.LLM_PROVIDER == "ollama":
        return OllamaClient()

    if settings.LLM_PROVIDER == "gemini" or settings.LLM_PROVIDER == "openai":
        return HostedLLMClient()

    logger.info("Defaulting to MockLLMClient.")
    return MockLLMClient()
