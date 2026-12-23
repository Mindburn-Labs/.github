# .github

The organization profile (`profile/README.md`) and the repository manifest
(`repo-manifest.yaml`). This repository is public: keep home-directory paths,
account details and internal plans out of it.

- `make check`, which CI runs, is `make lint` (manifest, baseline YAML and guard
  scripts) plus the Python unit tests. Lint checks the HELM ecosystem map only
  when `MINDBURN_WORKSPACE_ROOT` is set; read workspace paths from that variable.
- `repo-manifest.yaml` is the GitHub inventory, not deployment evidence. Where it
  disagrees with source, route registries, OpenAPI, release artifacts or GitOps
  manifests, those win.
- Protected paths: `profile/README.md`, `repo-manifest.yaml` and
  `.github/workflows/**`.
- Merge only on a green `ci / gate`. Never bypass a check, force-push or delete `main`,
  or demote, suspend or restrict an organization owner.
