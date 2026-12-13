# Contributing to Signet

Thank you for looking. Signet is a research prototype, and what helps it
most right now is **review of the design**, more than code.

## What helps most

- **Design review.** [REVIEW.md](REVIEW.md) lists, area by area (TPM,
  measured boot, the kernel module, the TEE, the watermark), the concrete
  questions we would like answered, with pointers to the specification and
  the code. Even "this part is broken because…" in two lines is very useful.
- **Attacks.** If you find a way to get a song key or the decrypted audio out
  of N2 or N1, or to remove or forge the watermark, please tell us (for
  security problems, see [SECURITY.md](SECURITY.md)).
- **Testing on real hardware.** Almost everything runs in emulators (swtpm,
  QEMU). Reports from real TPMs, firmware and distributions are welcome.

## How

- **Questions, ideas and bugs:** open an
  [issue](https://github.com/2minutos-hardware/signet/issues).
- **Vulnerabilities:** privately, as described in [SECURITY.md](SECURITY.md),
  not in a public issue.
- **Pull requests** are welcome. For anything larger than a small fix, please
  open an issue first so we can agree on the approach; the design changes
  quickly and is described in [SPEC.md](SPEC.md) and [FASE2.md](FASE2.md).
- A change to the format or to the security rules should update SPEC.md in
  the same pull request.

## Languages

Please write in English (or Spanish, if you prefer). The documents meant for
reviewers (README, SPEC, REVIEW, this file) are in English. The code
comments, the identifiers and the working notes (FASE2.md, CONTEXTO.md, the
LEEME files) are in Spanish; that is not going to change soon, and we are
happy to explain any part of them.

## How this is built

Most of the code and documents in this repository are written by an AI
assistant (Claude, by Anthropic) working with the maintainer, who directs
the design and decides what goes in. Commits written this way say so
(`Co-Authored-By: Claude`). We say it up front because it matters when you
decide how much to trust the code: it has tests, fuzzing and demos in CI,
but it has **not** been reviewed by an independent expert, which is exactly
why we are asking.

## Tests

The light tests run locally on Ubuntu 26.10 (x86-64); see
[README.md, "Running the demos"](README.md#running-the-demos):

```bash
./demo.sh
```

```bash
n2/pruebas/prueba_nucleo.sh
```

The heavy ones run in GitHub Actions:

| Workflow | What it does | When |
|---|---|---|
| `pruebas.yml` | unit tests, the watermark in C vs Python, fuzzing (libFuzzer, ASan, UBSan), the N3 demo | every push |
| `n2-vm.yml` | the whole N2 demo: Secure Boot, the module, several VMs with their own TPMs, the attacks | by hand |
| `uki-stub.yml` | self-approved UKIs compared with real `systemd-stub` boots (systemd 255 to 263) | when the UKI parser changes |
| `calibrar-marca.yml` | watermark calibration and attack benches on real music | by hand |

A pull request that touches the kernel module, the TA or the TPM code
should pass the N2 VM demo; we can run it for you.

## Licence

By contributing, you agree that your contributions are licensed like the
rest of the project: code under [GPL-2.0](LICENSE) (the kernel module uses
GPL-only kernel symbols), and the specification and documentation under
[CC BY 4.0](LICENSE-docs).
