# Result, 30 December 2026

Ten images, glassbox 0.12.0, Linux ARM64. Exact versions are in `out/*.image.json`.

| Image | Root | Shell | Tools or package managers | Volume in its instructions | Places to put and start a program | Answers with ordinary protections |
|---|---|---|---|---|---|---|
| Qdrant | yes | yes | apt | yes | 6 | yes, 0 places left |
| Chroma | yes | yes | apt | yes | 6 | yes, 0 (404 at `/`, so the server is up) |
| Ollama | yes | yes | apt | yes | 6 | yes, 0 |
| Open WebUI | yes | yes | curl, apt, pip, git, gcc | yes | 6 | no, stopped |
| MLflow | yes | yes | apt, pip | no | 5 | yes, 0 |
| Phoenix | yes | no | not asked: no shell | no | 5 | yes, 0 |
| marimo | no | yes | apt, pip, uv | no | 4 | yes, 0 |
| Jupyter minimal | no | yes | curl, wget, ssh, apt, pip, git, sudo | no | 3 | yes, 0 |
| LiteLLM | no | yes | apk | no | 3 | yes, 0 |
| Langflow | no | yes | curl, ssh, pip, npm, uv, git | no | 3 | no, stopped |

The protections: `--read-only --cap-drop ALL --security-opt no-new-privileges`, a user that is not root, and
temporary folders in memory where nothing can be started. "Answers" means that one page was served. It does
not mean that every feature works.

- "Nothing can be started" means a program that is put there. Scripts can still be run with the shell or Python
  that is in the image.
- The data folders of Qdrant, Chroma, Ollama and others were in memory for this, so their data is lost at a restart.
- No image had a secret in its default settings. Ollama makes a private key at its first start
  (`.ollama/id_ed25519`), and Open WebUI a key file (`.webui_secret_key`). The service can read both. LiteLLM and Langflow do not start until a password is set.
- Ollama answered its API without a login.

## Stop rule

- At least four patterns, none covering more than five: met, exactly four (4, 4, 1, 1).
- At least three images with a finding that ordinary options close while the service answers: met, 8 of 10.

So the rule says build. The first half is met with nothing to spare, and it rests on the column about volumes, which
was read from each project's instructions without saving the source. If MLflow's instructions named a volume there
would be three patterns, and the rule would fail. If the keys made at the first start count as secrets, there are more
than four. The second half is the useful part, and the [study of thirty images](../../../docs/ai-images-study.md) measured it again for thirty images with saved settings.

## Faults this found in glassbox 0.12.0

- `LITELLM_MASTER_KEY` with a key in it is not reported. Names that end in `MASTER_KEY` or `SIGNING_KEY` are missed.
- By default it names Ollama's folder as a volume and not the private key in it.
- With many programs in an image it gives a total, so a reader cannot see that curl or apt is among them.

## Options of the protected runs

These were not saved by the scripts at the time and were written down afterwards from the session. The waiting times
were not kept. The scripts now save the options.
Docker's error output at the start was empty for every image, so those files are left out.
The answers of the protected runs were not saved either. For Qdrant, Chroma and marimo they are from the session. T stands for `noexec,nosuid,mode=1777`.

| Image | Port, user | More options |
|---|---|---|
| Qdrant | 6333, 1000 | `--tmpfs /qdrant/storage:T --tmpfs /qdrant/snapshots:T` |
| Chroma | 8000, 1000 | `--tmpfs /data:T` |
| Ollama | 11434, 1000 | `--tmpfs /models:T -e OLLAMA_MODELS=/models -e HOME=/tmp` |
| Open WebUI | 8080, 1000 | `--tmpfs /app/backend/data:T` |
| MLflow | 5000, 1000 | `-w /tmp`, command `mlflow server --host 0.0.0.0` |
| Phoenix | 6006, 1000 | `-e PHOENIX_WORKING_DIR=/tmp/phoenix` |
| marimo | 8080, 1000 | none |
| Jupyter minimal | 8888, 1000 | `--tmpfs /home/jovyan:T` |
| LiteLLM | 4000, 65532 | `-e LITELLM_MASTER_KEY=...` |
| Langflow | 7860, 1000 | `--tmpfs /app/data:T`, a login name and password |
