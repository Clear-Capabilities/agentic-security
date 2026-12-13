# Local AI with MLX on Apple Silicon

**Maturity:** Preview. See the [capability registry](../capabilities.yaml) and the [maturity model](../how-it-works/maturity-model.md).

On a Mac with Apple Silicon, a model can be served by `mlx_lm.server`, Apple's MLX runtime, in place of Ollama. `agentic-security` reaches it through the `mlx` preset, which keeps the same promise as the other local presets: the prompt, which contains your source, goes to a loopback address or nowhere.

This page covers setup and what works. The loopback rule and the fields the preset reports are in the [local models contract](../reference/local-models-contract.md). For Ollama, see [Local AI with Ollama](ollama.md).

## What works with this preset

| Stage | With `mlx` |
|---|---|
| `hunt` (both strategies), including fix proposals from a hunt | Yes |
| Validation of scan findings | Yes |
| `fix --explain`, `fix --poc`, model-written patches for scan findings, `ask` | No. These use Ollama's structured-output and tool-call features and need the `ollama` preset |

## Set it up

```bash
python3 -m venv ~/.venvs/mlx-lm
~/.venvs/mlx-lm/bin/pip install mlx-lm
~/.venvs/mlx-lm/bin/mlx_lm.server --model mlx-community/Qwen3.5-9B-MLX-4bit \
  --host 127.0.0.1 --port 8080 --chat-template-args '{"enable_thinking": false}'
```

Then, in the shell that runs the scanner:

```bash
export AGENTIC_SECURITY_LLM_PRESET=mlx
agentic-security hunt --root . --strategy units
```

Three things to get right:

- **Use a Python that is not Anaconda's.** `mlx_lm.server` stops at start with `MLX requires Open MPI but this is MPICH` when the environment was made from an Anaconda Python, because that distribution ships a different MPI library. A Homebrew or python.org Python works.
- **Turn thinking off for a reasoning model.** Every answer the scanner asks for is one short JSON object. A reasoning model that thinks first spends the whole reply allowance on it and returns nothing, which the scanner reports as a failed call. `--chat-template-args '{"enable_thinking": false}'` is the server-side switch.
- **Keep `--host 127.0.0.1`.** The preset refuses any other address, so a server bound elsewhere cannot be used through it.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `AGENTIC_SECURITY_LLM_PRESET` | none | `mlx` selects this preset |
| `AGENTIC_SECURITY_MLX_HOST` | `http://127.0.0.1:8080` | Where the server listens. Loopback only, with no opt-out |
| `AGENTIC_SECURITY_LLM_MODEL` | `default_model` | The model named in each request. The default asks for the model the server was started with. A real model name makes the server load that model, and download it first if it is not on disk |
| `AGENTIC_SECURITY_MLX_REQUEST_TIMEOUT_MS` | `300000` | The longest one call may take |

## What was measured

One comparison, on a 2022 MacBook Air (M2, 16 GB), the same model (Qwen 3.5 9B, 4-bit) and the same three per-function hunt prompts, with other work running on the machine:

| | MLX | Ollama |
|---|---|---|
| Reading the prompt | about 134 tokens a second | about 129 |
| Writing the answer | about 23 tokens a second | 11 to 13 |
| A whole call with an empty answer | 4.8 to 6.8 s | 5.6 to 7.4 s |
| Peak memory | 5.9 GB | 9.1 GB loaded |

Most hunt calls return an empty answer, where the time goes into reading, so the gain there is small. Calls that write a full answer are about twice as fast. Three prompts on one machine: a first reading, not a benchmark.

## What this does not do

- **It does not check what the server is.** The preset checks where the request goes. Any program listening on that loopback port receives the prompt.
- **It does not confirm the model is local the way the Ollama preset does.** Ollama's listing says when a model forwards prompts to a remote host; this protocol has no such field. `mlx_lm.server` runs the model in its own process, and a different server on the same port may not.
- **No context-overflow check.** The Ollama preset detects a prompt cut to fit the model's window. This preset relies on the server; `mlx_lm.server` does not cut a prompt, and another server might.
- **Small models are weak at this work.** A 9B model finds far less than a hosted frontier model. See the [independent bench](../../bench/independent/README.md) for what has been measured.
