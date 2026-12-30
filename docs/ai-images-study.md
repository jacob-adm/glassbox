# What AI images leave open, and what Docker settings change

On 30 December 2026 I tested 30 public images that people use to host AI apps, such as Ollama, Qdrant,
Open WebUI and n8n. The question was what an intruder can do after breaking into the app, and whether
stricter Docker settings help. This page records the result, how it was measured, and what it does not show.

The data is the dataset `ai-image-settings` on Hugging Face. My account there is linked from
[my GitHub profile](https://github.com/jacob-adm). The dataset has a tested `docker run` command for 28 of the images,
and what glassbox found in each, without what the test itself caused.

## Result

| After breaking into the app, an intruder could | Image as it comes | With the stricter settings |
|---|---|---|
| copy in their own program and start it directly, from the folders checked | 28 of 28 | 2 of 28 |
| act as root, the container's administrator | 14 of 28 | 0 of 28 |
| use a shell that is already in the image, and run scripts with it | 27 of 28 | 27 of 28 |

The two left in the first row are Neo4j and LocalAI, which start programs from a folder they can write to.

**Conclusion:** the default settings give an intruder too much. Five Docker options close most of it, and
those 28 apps still start. The options limit the damage and do not stop the break-in. A login is still
needed, in front of the app where it has none, as with Ollama.

**What the settings cost:** all 28 apps passed one real task each, without and with the settings, such as storing
two vectors and finding the nearest, or answering a question. Other features were not tested. The commands keep
data in memory, so it is lost when the container stops.

**Not counted:** Flowise did not start either way. faster-whisper started as it comes, but not with the settings.

## The settings

`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--user` with a user that is not root, and
`--tmpfs` with `noexec` for the folders the app writes to. The dataset has the exact command for each image.

## How it was tested

Ten images came first, to decide whether a dataset was worth making. The
[plan](../benchmark/ai-images/first-ten/PLAN.md), with its rule for stopping, was written before the runs. The
[result](../benchmark/ai-images/first-ten/RESULT.md) said yes, and one half of the rule was met with nothing to
spare. The thirty images had no such plan: settings were adjusted until the apps worked.

Each of the thirty was started twice, as it comes and with the settings, on a network without internet.
glassbox 0.12.2 (`workload --public`) then ran inside, as the user that owns the app's port. A second script
gave the app a task.

At first 14 apps got only a basic check, such as opening the start page. A second round, with a
[plan](../benchmark/ai-images/real-use/PLAN.md) written before the first run, gave them a real task. It also
repeated Weaviate and Open WebUI, whose first task was too small. These 16 ran with internet access, because apps
such as Ollama download their model first. No command had to change. Some tasks needed options on top of the
command, such as the address of a small model in Ollama. The dataset's `added_for_test` column shows them.

Everything is in [`benchmark/ai-images`](../benchmark/ai-images):

| File | What it is |
|---|---|
| `images.json` | the images, their settings and waiting times |
| `measure.py`, `tasks.py` | run the images, do the tasks |
| `measured/` | the 60 raw results, complete |
| `build.py`, `check.py` | make the dataset's tables, and compare the tables and the page with the raw results |
| `try.sh` | runs a command of the dataset exactly as it is printed |
| `real-use/` | the plan, scripts and results of the second round |
| `first-ten/` | the plan, result, scripts and output of the first ten |

## Check it without Docker

Download the dataset to `/tmp/ai-image-settings`. Then, in `benchmark/ai-images`:

```sh
python3 check.py measured /tmp/ai-image-settings 0.12.2
python3 build.py measured /tmp/rebuilt
```

The last command makes the same two tables again. It leaves out glassbox's notes and what the test caused: the
app's own ports (104 findings), passwords made for the test (21) and the app's own files in memory folders (13).

## Measure it again

This needs Docker and the Linux ARM64 file of [glassbox](https://github.com/jacob-adm/glassbox/releases).
For one image:

```sh
python3 measure.py /path/to/glassbox /tmp/measured qdrant
sh try.sh /tmp/ai-image-settings qdrant 10
```

- Without a name, `measure.py` runs all thirty, which is about 60 GB of images.
- The last number of `try.sh` is a waiting time in seconds. Use the `wait` value of the image in `images.json`.
- Most images are named by a tag such as `latest`, so you may get a newer version. The dataset has the exact one.
- The containers, networks and volumes are removed afterwards. The images stay.

The second round also needs internet access, about 35 GB of images, and [uv](https://docs.astral.sh/uv/) with a
browser for the three apps that are used in one. In `benchmark/ai-images/real-use`:

```sh
uv run --with playwright==1.49.1 playwright install chromium
uv run --with playwright==1.49.1 python run.py /tmp/ai-image-settings /tmp/results.txt weaviate
```

- On Linux, use `playwright install --with-deps chromium`, which also installs system libraries and asks for
  administrator rights.
- Without a name, `run.py` runs all sixteen apps, one after the other. It sets the password, starts the small model
  where an app needs one, and removes the containers afterwards.
- `added.json` has the options that a task needs on top of the printed command.
- For speaches, first record "The quick brown fox jumps over the lazy dog" as `sentence.wav` in that folder. My
  recording is not included.

## What the testing corrected

- The first process of a container can be a starter that runs as root. The figures use the user that owns the
  app's port.
- glassbox 0.12.0 missed names that end in `MASTER_KEY`. Fixed in 0.12.2.
- It also took a service's own files in memory for mounted secrets. 0.12.2 does so less often: a file whose path
  sounds secret is still reported, 13 times in these results.
- The first published version of the dataset left Phoenix with its known default admin password, hid Open
  WebUI's search model, and gave three apps no folder for models or notebooks. A review found it, and six images
  were measured again.
- In the second round, n8n, promptfoo and marimo were first tested by a command inside the container. That does not
  use the running app, so they were tested again through their own web servers. The output of the first
  tries was not kept.
- LocalAI needs its folder for programs: with `noexec` there it fails with "permission denied", as
  `real-use/out/results.txt` shows. LocalAI was run twice with `run.py`, because Hugging Face limited the downloads
  in the first run. Its lines are from the second.

## What it does not show

- Whether a model's answer is right. Only LobeChat and promptfoo had to answer "Paris", and speaches had to hear
  the right words. For the others an answer was enough, and the small model once named Angers as the capital of France.
- How often such apps are broken into, or how someone gets in.
- Whether every feature of an app works with the settings.
- How the images behave on x86-64, with a volume, or in another version.
- Folders outside the home and working folders, `/tmp`, `/var/tmp`, `/dev/shm` and mounted folders.

All 28 printed commands worked when I ran them with `try.sh`. That output was not kept.
`measure.py` now downloads an image before it starts it, and `harden.sh` accepts another output folder. Neither
was so in the recorded runs. One-time tokens and a public key from test containers were replaced by `REMOVED` in
the logs of the first ten.
