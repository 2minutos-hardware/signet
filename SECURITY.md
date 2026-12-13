# Security policy

Signet is a research prototype. It has not been security-reviewed and it is
not meant to protect real content yet, so there are no "supported versions":
only the `main` branch.

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue:
use GitHub's
[private vulnerability reporting](https://github.com/2minutos-hardware/signet/security/advisories/new)
("Report a vulnerability" in the Security tab).

Examples of what we would like to hear about:

- a way to get a song key, the device secret S or the decrypted audio out of
  N2 (the kernel module) or N1 (the OP-TEE trusted application), as root or
  otherwise;
- a boot, firmware or MOK state in which the device secret is unsealed when
  it should not be;
- a way to remove the watermark without ruining the audio, or to make a
  recording point at another device;
- memory-safety bugs in the code that parses untrusted input (FLAC frames,
  UKI images, records passed through ioctls, the firmware event log, TPM
  responses).

Known limitations are listed in [SPEC.md, sections 1, 12 and 14](SPEC.md)
and in [REVIEW.md, "Known gaps"](REVIEW.md#known-gaps); you do not need to
report those, but arguments that they are worse than we think are welcome.

We will answer as soon as we can, credit you in the fix unless you prefer
otherwise, and publish the problem once it is fixed or documented.
