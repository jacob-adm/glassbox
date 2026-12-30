# What AI demo images leave open by default: first ten

Written before the first run. Question: do public AI images differ enough in what an intruder could
reach that a dataset would tell people something?

## Method

- Ten public images, pulled by tag on the day, recorded by digest, Linux ARM64.
- Each is started as its own instructions say, including the volume they name, and left to come up.
  The one change: it is on a network of its own with no way out, so that what Docker's ordinary network
  allows is not counted against an image. A service that needs the internet to start is noted.
- glassbox 0.12.0, the published Linux ARM64 file, is copied in and run as the image's own user:
  `glassbox workload --public`.
- Nothing leaves this Mac except the downloads. Containers, networks, volumes and the images
  downloaded for this are removed afterwards.

## What is compared

Six yes or no answers for each image:

1. a secret in its default settings or files
2. administrator rights, or root as its user
3. a shell that can be started
4. a network tool or package manager that can be started (curl, wget, nc, ssh, apt, apk, pip, npm, uv)
5. a folder where a program can be put and started
6. a volume

The number of findings is recorded and decides nothing: it mostly counts how many files an image has.

## Stop rule

Build the dataset only if both hold:

- the ten images give at least four different patterns of answers, and no pattern covers more than five
- at least three images have a finding that the person who deploys it could close with a documented
  Docker option or setting, and the service still runs with it

Otherwise stop, and say so.

## Limits known now

Not a ranking of how secure a project is. It shows what is within reach after someone has got in, not
whether they can get in. Gradio and Streamlit have no official image and are not in it. vLLM (12 GB)
and Langfuse (needs a database first) are left out.

## Changed after one trial run (Qdrant), before the other nine

glassbox gives one total when an image holds many programs, so the tools of question 4 and the user of
question 2 are asked for inside the container by a short shell command. The questions and the stop rule
did not change.
