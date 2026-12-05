# Contributing to Netwatch

1. Before editing, state the user-visible behavior, the existing behavior to preserve, and the inputs or privileges the change touches. Pick regression cases for the failure modes that apply (empty or old data, rapid changes, subprocess failure, permission boundaries).
2. Use the existing collector, query, UI components, and logging where they fit. Keep local inspection read-only. Treat collector data, database fields, network responses, and IPC as untrusted: use plain-text display, bound parsing and work, and bind SQL values. Run subprocesses without a shell and keep private content out of their arguments and logs.
3. Add focused regression tests alongside behavior changes. Prefer synthetic records in a temporary state directory and offscreen QML checks over live capture, downloaded data, or privileged helpers. For panel changes, check empty/error states, keyboard and mouse behavior, and whether a late result can appear under newer filters.
4. Before handoff, run the affected tests, `omarchy plugin validate .`, and `git diff --check`; check the rendered UI when layout or interaction changes. Update the README if behavior, setup, or verification changed. When an independent review is requested, have it check the final diff for correctness and security, fix confirmed issues, and rerun the affected checks. Report anything you couldn't verify.

## Marketplace releases

- Keep the base install usable without root, IP database downloads, or an AI backend. List optional packages, network access, and privileged actions in the README; keep previews synthetic.
- Keep the Marketplace `preview.png` at the repository root. Put README-only images in `assets/`.
- Use the upstream [submission guide](https://github.com/omacom/omarchy-plugin-marketplace/blob/main/SUBMISSION.md) and [security baseline](https://github.com/omacom/omarchy-plugin-marketplace/blob/main/SECURITY.md#automated-security-baseline). Check the public release commit, not just the working tree. A local preflight is not Marketplace verification. If the optional helper installer ships, disclose its privileged actions and systemd services in the submission notes.
