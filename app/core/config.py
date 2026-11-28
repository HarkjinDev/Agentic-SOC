from dataclasses import dataclass
import os
from pathlib import Path

@dataclass(frozen=True)
class Config:
    root: Path
    data_dir: Path
    engine: str = "docker-agent"
    agent_url: str = "http://127.0.0.1:8080"
    agent_name: str = "soc-agent"
    model: str = "gemini/gemini-3.1-flash-lite"
    admin_token: str = ""
    agent_token: str = ""
    attack_data_dir: Path | None = None


def load_config() -> Config:
    root = Path(os.getenv("SOC_ROOT", str(Path(__file__).resolve().parents[2]))).resolve()
    return Config(
        root=root,
        data_dir=Path(os.getenv("SOC_DATA_DIR", str(root / "data"))).resolve(),
        engine=os.getenv("SOC_ENGINE", "docker-agent"),
        agent_url=os.getenv("SOC_DOCKER_AGENT_URL", "http://127.0.0.1:8080").rstrip("/"),
        agent_name=os.getenv("SOC_DOCKER_AGENT_NAME", "soc-agent"),
        model=os.getenv("SOC_DEFAULT_MODEL", "gemini/gemini-3.1-flash-lite"),
        admin_token=os.getenv("SOC_ADMIN_TOKEN", ""),
        agent_token=os.getenv("DOCKER_AGENT_TOKEN", ""),
        attack_data_dir=Path(os.getenv("SOC_ATTACK_DATA_DIR", str(root / "attack-data"))).resolve(),
    )
