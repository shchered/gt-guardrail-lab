"""Preflight: one short call to each model with thinking off.

    python preflight.py                                  # default models
    python preflight.py qwen3:8b gemma4:latest           # or name your own

Uses $OLLAMA_HOST (default http://127.0.0.1:11434). Expect "OK ... reply='7'".
The first call to each model includes load time, so it can take a while.
"""
import sys
import time

from gtlab.llm import OllamaClient

models = sys.argv[1:] or ["qwen3:8b", "gemma4:latest", "qwen3.6:35b-a3b-q8_0"]
c = OllamaClient(think=False)
print(f"Server: {c.host}")
for m in models:
    t = time.time()
    try:
        r = c.chat(m, [{"role": "user", "content": "Reply with the single digit 7."}],
                   temperature=0, max_tokens=8)
        status = "OK" if r.strip() else "EMPTY REPLY"
        print(f"{m:28s} {status:12s} {time.time() - t:6.1f}s  reply={r!r}")
    except Exception as e:
        print(f"{m:28s} FAILED       {time.time() - t:6.1f}s  {e}")
