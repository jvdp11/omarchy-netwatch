"""Shared AI-backend layer for jvdp.netwatch (netwatch-analyze and netwatch-cve).

One call to a coding agent or local model, returning JSON that matches a schema. For work that
must not touch the machine (traffic review, CVE analysis), only the inference-only backends are
run: Claude (--safe-mode --restricted, no tools, no MCP, no sessions) and local Ollama. The others
are listed for the UI but refused, because read-only execution cannot be proven for them.
"""

import json
import math
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

HOME = Path.home()
OMARCHY_AGENT = HOME / ".config/omarchy/defaults/agent"
CHARS_PER_TOKEN = 3.5
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
MAX_OLLAMA_BYTES = 32 * 1024 * 1024
MAX_CLI_BYTES = 16 * 1024 * 1024
OLLAMA_PATHS = {"/api/tags", "/api/pull", "/api/chat"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class BackendError(Exception):
    pass


def validate_model(model):
    if not model:
        return ""
    model = str(model).strip()
    if not MODEL_RE.fullmatch(model):
        raise BackendError(f"Invalid model name {model[:60]!r}")
    return model


def run(cmd, stdin=None, timeout=900, cwd=None):
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=out_f, stderr=err_f, cwd=cwd)
        try:
            if stdin is not None:
                try:
                    proc.stdin.write(stdin.encode("utf-8"))
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read(MAX_CLI_BYTES + 1)
        stderr = err_f.read(65536)
    if len(stdout) > MAX_CLI_BYTES:
        raise BackendError(f"{cmd[0]} output too large")
    if proc.returncode != 0:
        detail = (stderr or stdout).decode("utf-8", "replace").strip()[-400:]
        raise BackendError(f"{cmd[0]} exited with {proc.returncode}: {detail}")
    return stdout.decode("utf-8", "replace")


def ask_claude(model, system, user, schema):
    model = validate_model(model)
    cmd = ["claude", "--safe-mode", "--restricted", "-p", "--output-format", "json", "--no-session-persistence",
           # No tools, MCP servers, skills or settings: a plain, lean model call.
           "--tools", "", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
           "--disable-slash-commands", "--setting-sources", "",
           "--system-prompt", system, "--json-schema", json.dumps(schema)]
    if model:
        cmd += ["--model", model]
    with tempfile.TemporaryDirectory(prefix="netwatch-ai-") as tmp:
        raw = run(cmd, stdin=user, cwd=tmp)
    try:
        out = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise BackendError(f"claude returned invalid JSON: {e}")
    if not isinstance(out, dict) or out.get("is_error") or not isinstance(out.get("structured_output"), dict):
        detail = out.get("result") or out.get("subtype") if isinstance(out, dict) else "unexpected reply"
        raise BackendError(f"claude: {detail}")
    return out["structured_output"]


def ollama_api(path, payload=None, timeout=1800):
    if path not in OLLAMA_PATHS:
        raise BackendError("Unsupported local Ollama endpoint")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request("http://127.0.0.1:11434" + path, data=data, headers={"Content-Type": "application/json"})
    # Never route local Ollama traffic through a proxy or follow a redirect.
    with LOCAL_OPENER.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_OLLAMA_BYTES + 1)
    if len(raw) > MAX_OLLAMA_BYTES:
        raise BackendError("Ollama response too large")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise BackendError(f"Ollama returned invalid JSON: {e}")
    if not isinstance(data, dict):
        raise BackendError("Ollama returned an unexpected response")
    return data


def ask_ollama(model, system, user, schema):
    model = validate_model(model) or "qwen3:14b"
    try:
        models = ollama_api("/api/tags", timeout=10).get("models")
        if not isinstance(models, list):
            raise BackendError("Ollama returned an unexpected model list")
        names = {m["name"] for m in models if isinstance(m, dict) and isinstance(m.get("name"), str)}
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise BackendError(f"Ollama is not running ({e})")
    if model not in names and f"{model}:latest" not in names:
        ollama_api("/api/pull", {"model": model, "stream": False}, timeout=7200)
    tokens = (len(system) + len(user)) / CHARS_PER_TOKEN + 4000
    reply = ollama_api("/api/chat", {
        "model": model, "stream": False, "think": False, "format": schema,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "options": {"temperature": 0.2, "num_ctx": min(65536, max(8192, 2048 * math.ceil(tokens / 2048)))},
    })
    message = reply.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise BackendError("Ollama returned an unexpected chat response")
    try:
        parsed = json.loads(content)
    except (ValueError, RecursionError) as e:
        raise BackendError(f"Ollama returned invalid JSON: {e}")
    if not isinstance(parsed, dict):
        raise BackendError("Ollama did not return a JSON object")
    return parsed


SAFE_BACKENDS = frozenset(("claude", "ollama"))

BACKENDS = {  # id: (binary, label, local, ask)
    "claude": ("claude", "Claude", False, ask_claude),
    "codex": ("codex", "Codex", False, None),
    "gemini": ("gemini", "Gemini", False, None),
    "opencode": ("opencode", "OpenCode", False, None),
    "cursor-agent": ("cursor-agent", "Cursor", False, None),
    "copilot": ("copilot", "GitHub Copilot", False, None),
    "ollama": ("ollama", "Ollama (local)", True, ask_ollama),
}


def omarchy_agent():
    try:
        return OMARCHY_AGENT.read_text().strip()
    except OSError:
        return ""


def resolve(backend, safe_only=True):
    """Resolve an installed inference-only backend; keep the old argument for callers."""
    if not safe_only:
        raise BackendError("Only inference-only execution is supported")
    allowed = SAFE_BACKENDS
    installed = [b for b, (binary, *_rest) in BACKENDS.items() if b in allowed and shutil.which(binary)]
    if backend == "omarchy":
        agent = omarchy_agent()
        backend = agent if agent in allowed else "auto"
    if backend == "auto":
        if not installed:
            raise BackendError("No inference-only backend installed (Claude or local Ollama)")
        return installed[0]
    if backend in BACKENDS and backend not in allowed:
        raise BackendError(f"{backend} is disabled: inference-only execution cannot be enforced; choose Claude or Ollama")
    if backend not in BACKENDS:
        raise BackendError(f"Unknown backend {backend!r}")
    if not shutil.which(BACKENDS[backend][0]):
        raise BackendError(f"{BACKENDS[backend][1]} isn't installed")
    return backend


def ask(backend, model, system, user, schema, safe_only=True):
    """Resolve the backend and ask it; returns the parsed JSON object."""
    return BACKENDS[resolve(backend, safe_only)][3](model, system, user, schema)


def backends_info():
    """What the UI lists under Settings: every backend, with whether it is installed and safe."""
    agent = omarchy_agent()
    effective = {}
    for choice in ("omarchy", "auto"):
        try:
            effective[choice] = resolve(choice)
        except BackendError:
            effective[choice] = None
    return {
        "omarchyAgent": agent, "omarchySupported": agent in SAFE_BACKENDS, "effective": effective,
        "backends": [{"id": b, "label": label, "local": local,
                      "installed": b in SAFE_BACKENDS and bool(shutil.which(binary)), "safe": b in SAFE_BACKENDS}
                     for b, (binary, label, local, _ask) in BACKENDS.items()],
    }
