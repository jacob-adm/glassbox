# Plan: a real task for the fourteen images that only answered a request

Written before the first run, 30 December 2026. Images, versions and commands are those of the dataset.

Each task is done twice: with the image as it comes, and with the printed command. Only what the task needs is added,
such as the address of the model, and each addition is written down.

| Image | It works if |
|---|---|
| ollama | it downloads a small model and answers a question with text |
| localai | it installs a model from its own list and answers a question with text |
| speaches | it turns a recorded sentence into text that has the sentence's main words |
| litellm | a question sent to it is answered by the model in Ollama |
| pipelines | a small plugin is uploaded and its own answer comes back |
| anythingllm | a question in a workspace is answered by the model in Ollama |
| lobechat, nextweb | a question sent through the app's own server is answered by the model in Ollama |
| promptfoo | a test of one prompt against the model in Ollama finishes and is stored |
| n8n | a workflow is created and run, and its result is read back |
| labelstudio | an item is imported, labelled and exported with its label |
| marimo | a notebook is saved and run, and gives the right result |
| codeserver | a file is saved through the app and read back after a page reload |
| searxng | a web search returns at least one result |

- A small model may answer wrongly. The task asks whether an answer comes back, not whether it is right.
- "Works with the settings" counts only if the task also works without them. If it fails in both, the row stays `responds` and says why.
- If only the settings make it fail, the command is corrected and run again as printed. A folder where programs may start is a last resort and is named.
- Models run on this Mac. SearXNG sends one harmless search. No account, no paid service.
- The dataset changes only after a second agent's review and the user's yes.
