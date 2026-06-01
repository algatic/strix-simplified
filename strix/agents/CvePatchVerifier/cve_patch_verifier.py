from strix.agents.base_agent import BaseAgent
from strix.llm.config import LLMConfig


class CvePatchVerifier(BaseAgent):
    max_iterations = 60

    def __init__(self, config: dict):
        config.setdefault(
            "llm_config",
            LLMConfig(scan_mode="standard", is_whitebox=True, interactive=False),
        )
        super().__init__(config)
