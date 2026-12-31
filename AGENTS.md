# Nubis Weather policies

The VEX statements and accepted risks that
[Flux Scanner](https://github.com/controlplaneio-fluxcd/flux-scanner) applies
to its reports. A merge to `main` applies to every namespace of dev, staging
and production, with no promotion: the approval of the pull request is the
decision.

The `flux-scanner` skill says which document a finding needs and how to write
it. It is published as `ghcr.io/controlplaneio-fluxcd/flux-scanner-skills`.
This file has only the rules of this repository.

## Layout

```sh
security/
├── vex/              # OpenVEX documents
└── accepted-risks/   # accepted-risk documents
schemas/vex.json      # what an OpenVEX document may hold here
scripts/validate.py   # the checks of a pull request
```

- One file per image in each directory, named after the last segment of the
  image repository: `security/vex/valkey.json`.
- `@id` is `https://github.com/nubis-weather/k8s-policies/` followed by the
  path of the file.
- `author` is always `platform-team`. The person who decided is the one who
  approves the pull request.
- The environments can run different versions of an image, and a decision
  reaches all of them: check it against each version, and each workload that
  runs the image.

## Pull requests

One decision per pull request. Its description has the finding as the report
shows it, the evidence for the decision and what was not verified.

`./scripts/validate.py` checks every document and needs
[uv](https://docs.astral.sh/uv/). On a pull request the `documents` check also
rejects a changed file that holds an expired risk: renew or remove the entry.

## Delivery

A merge that changes `security/` publishes it as the OCI artifact
`ghcr.io/nubis-weather/k8s-policies/security`, signed by `push-security.yaml`
on `main`, and moves its `main` tag, which every cluster follows. When a run
failed, start it again:

```sh
gh workflow run push-security.yaml --repo nubis-weather/k8s-policies
```
