"""Where the tool keeps its files, and which model each provider uses by default."""

import os
import sys
from pathlib import Path


def data_dir() -> Path:
    """Where scans, runs and corpora are kept: one folder per user, never the current one.

    They hold raw secrets (invariant 1), so the place doesn't depend on where the
    tool is started from. SECRET_TRIAGE_DATA_DIR=/some/path puts them elsewhere.
    """
    override = os.environ.get("SECRET_TRIAGE_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        return (Path(local) if local else Path.home() / "AppData" / "Local") / "secret-triage"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "secret-triage"
    shared = os.environ.get("XDG_DATA_HOME")
    return (Path(shared) if shared else Path.home() / ".local" / "share") / "secret-triage"


# one file per scan, raw values and labels included, e.g. scans/share-20261013-142501.jsonl
def scans_dir() -> Path:
    return data_dir() / "scans"


# one file per triage run: its settings, then a verdict per line
def runs_dir() -> Path:
    return data_dir() / "runs"


# generated corpora, e.g. corpus/synthetic-42-400.jsonl
def corpus_dir() -> Path:
    return data_dir() / "corpus"


# what the corpora are built from, downloaded once: GovDocs1's zips, CredData's checkout
def corpus_cache() -> Path:
    return corpus_dir() / "cache"


# programs the tool fetches itself: betterleaks
def tools_dir() -> Path:
    return data_dir() / "bin"


def private(directory: Path) -> Path:
    """Create `directory` and the data folder above it, readable by their owner only."""
    # mkdir's mode only applies to the last folder: the data folder is made first, on its own
    data_dir().mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


# where `--provider local` sends its requests: LM Studio's default.
# Ollama listens on http://localhost:11434/v1, llama.cpp's server on http://localhost:8080/v1
LOCAL_BASE_URL = "http://localhost:1234/v1"

# Anthropic's API, unless a gateway in front of it is given instead
ANTHROPIC_BASE_URL = "https://api.anthropic.com"

# APIs that speak the OpenAI chat API, offered by name when the model is set up.
# Any other one works too, by its address: add it here to offer it by name
API_PRESETS: dict[str, str] = {
    "OpenAI": "https://api.openai.com/v1",
    "Mistral": "https://api.mistral.ai/v1",
    "Google Gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "OpenRouter": "https://openrouter.ai/api/v1",
    "Groq": "https://api.groq.com/openai/v1",
    "DeepSeek": "https://api.deepseek.com/v1",
}

# the model each provider gets when --model is not given. local: the one model the
# pipeline is built and measured with. anthropic: the small fast one, a verdict is
# a short answer. codex: the account's own default. openai-compatible: none, it
# depends on the API
DEFAULT_MODELS: dict[str, str | None] = {
    "local": "google/gemma-4-12b-qat",
    "openai-compatible": None,
    "anthropic": "claude-haiku-5-5",
    "claude-code": "haiku",
    "codex": None,
}
