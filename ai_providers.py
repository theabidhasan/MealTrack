"""
ai_providers.py — which AI back-ends the ledger assistant can use.

Three OpenAI-compatible providers are supported, and any subset of them can
be switched on. Nothing here touches Flask or the database, so it can also
be run as a command line helper:

    python ai_providers.py                    # which providers are configured?
    python ai_providers.py models groq        # list the model ids your key can use
    python ai_providers.py models openrouter free   # only ids containing "free"
    python ai_providers.py models gemini free # Gemini has no ":free" suffix, but
                                               # this still lists every id your key can use

Configuration (all read from the environment / .env):

  OpenRouter   OPENROUTER_API_KEY            required to enable
               OPENROUTER_MODEL              default moonshotai/kimi-k3 (paid on OpenRouter)
               OPENROUTER_FALLBACK_MODELS    default openrouter/free  (comma separated, "" = none)
               OPENROUTER_REASONING_EFFORT   default low  (none|minimal|low|medium|high|xhigh, "" = omit)
               OPENROUTER_MAX_TOKENS         default 2500
               OPENROUTER_BASE_URL / OPENROUTER_SITE_URL / OPENROUTER_DATA_COLLECTION

  Groq         GROQ_API_KEY                  required to enable (starts with gsk_)
               GROQ_MODEL                    default openai/gpt-oss-120b
               GROQ_FALLBACK_MODELS          default openai/gpt-oss-20b  ("" = none)
               GROQ_REASONING_EFFORT         default low  (gpt-oss: low|medium|high; "" = omit)
               GROQ_MAX_TOKENS               default 1500 (Groq's free plan limits tokens per minute)
               GROQ_BASE_URL

  Gemini       GEMINI_API_KEY                required to enable — create a free key at
                                              aistudio.google.com/apikey (no credit card needed;
                                              Google AI Studio's free tier covers the Flash /
                                              Flash-Lite models below at no cost, with daily and
                                              per-minute request caps).
               GEMINI_MODEL                  default gemini-flash-lite-latest — a version-less
                                              alias that always points at Google's current
                                              fastest/cheapest Flash-Lite model, so this never
                                              goes stale when Google renames or retires a model.
               GEMINI_FALLBACK_MODELS        default gemini-flash-latest  (comma separated, "" = none;
                                              the plain "flash" alias — a bit more capable, still free-tier)
               GEMINI_REASONING_EFFORT       default low  (none|low|medium|high, "" = omit;
                                              unsupported on some models — dropped automatically on HTTP 400)
               GEMINI_MAX_TOKENS             default 2000
               GEMINI_BASE_URL               default https://generativelanguage.googleapis.com/v1beta/openai
                                              (Google's own OpenAI-compatible endpoint — no extra
                                              SDK, just the same Bearer-token chat/completions call
                                              used for OpenRouter and Groq above)

  Choosing     AI_PROVIDER = openrouter | groq | gemini   which one the chat uses by default.
               When more than one is configured the Assistant tab shows a selector, so each
               person can pick per question. The browser can only pick among the
               providers configured here — it can never supply a URL, key or model.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

import requests

ORDER = ("openrouter", "groq", "gemini")
_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh")


def _int(name, default):
    try:
        return int((os.environ.get(name) or "").strip() or default)
    except ValueError:
        return default


def _csv(name, default):
    """Unset -> default. Set but empty -> no fallbacks (a deliberate choice)."""
    raw = os.environ.get(name)
    raw = default if raw is None else raw
    out = []
    for part in raw.split(","):
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out


@dataclass
class Provider:
    id: str
    label: str
    base_url: str
    api_key: str
    model: str
    fallbacks: list = field(default_factory=list)
    max_tokens: int = 2000
    reasoning_effort: str = ""     # "" = send nothing
    key_env: str = ""              # env var names, for error messages
    model_env: str = ""
    site_url: str = ""             # OpenRouter only
    data_collection: str = ""      # OpenRouter only: "", "allow", "deny"

    @property
    def enabled(self):
        return bool(self.api_key and self.model)

    @property
    def models(self):
        """Primary first, then fallbacks, no duplicates."""
        out = []
        for m in [self.model] + list(self.fallbacks):
            if m and m not in out:
                out.append(m)
        return out

    @property
    def sends_reasoning(self):
        if self.id == "openrouter":
            return self.reasoning_effort in _EFFORTS
        return bool(self.reasoning_effort)

    def disabled_reason(self):
        if not self.api_key:
            return f"{self.key_env} is not set"
        if not self.model:
            return f"{self.model_env} is not set"
        return ""


def load_providers():
    """Read the environment fresh. Returns {id: Provider} in ORDER."""
    env = os.environ.get
    openrouter = Provider(
        id="openrouter",
        label="OpenRouter",
        base_url=((env("OPENROUTER_BASE_URL") or "").strip() or "https://openrouter.ai/api/v1").rstrip("/"),
        api_key=(env("OPENROUTER_API_KEY") or "").strip(),
        model=(env("OPENROUTER_MODEL") or "").strip() or "moonshotai/kimi-k3",
        fallbacks=_csv("OPENROUTER_FALLBACK_MODELS", "openrouter/free"),
        max_tokens=_int("OPENROUTER_MAX_TOKENS", 2500),
        reasoning_effort=(env("OPENROUTER_REASONING_EFFORT") if env("OPENROUTER_REASONING_EFFORT") is not None else "low").strip().lower(),
        key_env="OPENROUTER_API_KEY",
        model_env="OPENROUTER_MODEL",
        site_url=(env("OPENROUTER_SITE_URL") or "").strip(),
        data_collection=(env("OPENROUTER_DATA_COLLECTION") or "").strip().lower(),
    )
    groq = Provider(
        id="groq",
        label="Groq",
        base_url=((env("GROQ_BASE_URL") or "").strip() or "https://api.groq.com/openai/v1").rstrip("/"),
        api_key=(env("GROQ_API_KEY") or "").strip(),
        model=(env("GROQ_MODEL") or "").strip() or "openai/gpt-oss-120b",
        fallbacks=_csv("GROQ_FALLBACK_MODELS", "openai/gpt-oss-20b"),
        max_tokens=_int("GROQ_MAX_TOKENS", 1500),
        reasoning_effort=(env("GROQ_REASONING_EFFORT") if env("GROQ_REASONING_EFFORT") is not None else "low").strip().lower(),
        key_env="GROQ_API_KEY",
        model_env="GROQ_MODEL",
    )
    gemini = Provider(
        id="gemini",
        label="Gemini",
        base_url=((env("GEMINI_BASE_URL") or "").strip() or "https://generativelanguage.googleapis.com/v1beta/openai").rstrip("/"),
        api_key=(env("GEMINI_API_KEY") or "").strip(),
        # Version-less aliases (Google resolves these to its current model),
        # so this default never silently breaks when a dated model is retired.
        model=(env("GEMINI_MODEL") or "").strip() or "gemini-flash-lite-latest",
        fallbacks=_csv("GEMINI_FALLBACK_MODELS", "gemini-flash-latest"),
        max_tokens=_int("GEMINI_MAX_TOKENS", 2000),
        reasoning_effort=(env("GEMINI_REASONING_EFFORT") if env("GEMINI_REASONING_EFFORT") is not None else "low").strip().lower(),
        key_env="GEMINI_API_KEY",
        model_env="GEMINI_MODEL",
    )
    return {"openrouter": openrouter, "groq": groq, "gemini": gemini}


def enabled_providers(providers):
    return [providers[i] for i in ORDER if providers[i].enabled]


def default_provider(providers):
    """AI_PROVIDER if that one is configured, else the first configured one."""
    live = enabled_providers(providers)
    if not live:
        return None
    wanted = (os.environ.get("AI_PROVIDER") or "").strip().lower()
    for p in live:
        if p.id == wanted:
            return p
    return live[0]


def _list_gemini_models(provider, timeout):
    """Gemini's OpenAI-compat /models endpoint has been unreliable (Google's
    own forum has reports of it returning 401 even with a valid key), so this
    walks Google's native, well-supported ListModels endpoint instead and
    reshapes it to the same "sorted list of ids" contract as every other
    provider. Only models that actually support chat (generateContent) are
    returned — the native list also includes embedding/imagen/etc. models
    that would just be noise here."""
    ids, page_token = [], None
    root = provider.base_url.rsplit("/openai", 1)[0]  # .../v1beta/openai -> .../v1beta
    while True:
        params = {"pageSize": 200}
        if page_token:
            params["pageToken"] = page_token
        try:
            r = requests.get(f"{root}/models", params=params,
                             headers={"x-goog-api-key": provider.api_key}, timeout=timeout)
        except requests.RequestException as exc:
            raise RuntimeError(f"could not reach {provider.label}: {type(exc).__name__}") from exc
        if r.status_code != 200:
            raise RuntimeError(f"{provider.label} answered HTTP {r.status_code}: {(r.text or '')[:200]}")
        data = r.json()
        for m in data.get("models") or []:
            methods = m.get("supportedGenerationMethods") or []
            name = m.get("name") or ""
            if "generateContent" in methods and name:
                ids.append(name.split("/", 1)[-1])  # "models/gemini-flash-latest" -> "gemini-flash-latest"
        page_token = data.get("nextPageToken")
        if not page_token:
            break
    return sorted(set(ids))


def list_models(provider, timeout=20):
    """Sorted list of model ids the provider's key can use."""
    if not provider.api_key:
        raise RuntimeError(f"{provider.key_env} is not set")
    if provider.id == "gemini":
        return _list_gemini_models(provider, timeout)
    try:
        r = requests.get(f"{provider.base_url}/models",
                         headers={"Authorization": f"Bearer {provider.api_key}"}, timeout=timeout)
    except requests.RequestException as exc:
        raise RuntimeError(f"could not reach {provider.label}: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise RuntimeError(f"{provider.label} answered HTTP {r.status_code}: {(r.text or '')[:200]}")
    data = r.json().get("data") or []
    return sorted(str(m.get("id")) for m in data if isinstance(m, dict) and m.get("id"))


def _main(argv):
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass
    providers = load_providers()

    if len(argv) >= 2 and argv[0] == "models":
        p = providers.get(argv[1].lower())
        if not p:
            print(f"unknown provider {argv[1]!r}; choose from: {', '.join(ORDER)}")
            return 2
        needle = argv[2].lower() if len(argv) > 2 else ""
        try:
            ids = [m for m in list_models(p) if needle in m.lower()]
        except RuntimeError as exc:
            print(f"error: {exc}")
            return 1
        print(f"{len(ids)} model id(s) from {p.label}" + (f" containing {needle!r}" if needle else "") + ":")
        for m in ids:
            print("  " + m)
        print(f"\nSet {p.model_env}=<one of the ids above> to use it.")
        return 0

    default = default_provider(providers)
    for pid in ORDER:
        p = providers[pid]
        state = "ON " if p.enabled else "off"
        extra = f"model={p.model}  fallbacks={p.fallbacks or 'none'}" if p.enabled else p.disabled_reason()
        star = "  <- default" if default and default.id == pid else ""
        print(f"[{state}] {p.label:<10} {extra}{star}")
    if not default:
        print("\nNothing is configured. Set one or more of OPENROUTER_API_KEY, GROQ_API_KEY, GEMINI_API_KEY.")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
