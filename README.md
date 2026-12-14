# Signet

[![Tests](https://github.com/2minutos-hardware/signet/actions/workflows/pruebas.yml/badge.svg)](https://github.com/2minutos-hardware/signet/actions/workflows/pruebas.yml)
[![N2 VM demo](https://github.com/2minutos-hardware/signet/actions/workflows/n2-vm.yml/badge.svg)](https://github.com/2minutos-hardware/signet/actions/workflows/n2-vm.yml)

**Music you actually own.** Signet is an open file format, and a research
prototype, for buying music once and keeping it:

- it plays on *your* devices, with no internet connection and no account;
- the file can't simply be shared;
- any copy that leaks carries a mark that traces it back to the device it
  came from.

A song is encrypted **once** at the source. Each purchase only adds a small
licence: the song key, sealed to the buyer's device so that only that
device's secure hardware (a TPM or a TEE) can open it. Every device runs the
same open player, but each one has its own secret, its own "dialect". What
comes out of the speakers carries a watermark that identifies the
device.

> Status: **research prototype.** Almost everything below runs in emulators
> (swtpm, QEMU); the N2 TPM core has also run on a real TPM (AMD Pluton).
> Nothing here has been security-reviewed, and it is not meant to protect
> real content yet. **If you know TPMs, measured boot, the Linux kernel,
> TEEs or audio watermarking, [here is what we would like you to look at](REVIEW.md).**
> How to take part: [CONTRIBUTING.md](CONTRIBUTING.md); security problems,
> privately: [SECURITY.md](SECURITY.md).

**Specification:** [SPEC.md](SPEC.md), version 0.1 (draft). It covers the
file format, the licence, the watermark, and the N2 and N1 profiles, with
test vectors.

## Security levels

| Level | Where the music is decrypted | Prototype | Demonstrated in |
|---|---|---|---|
| **N3** | A user-space player + the TPM | `signet/` (Python) | `demo.sh`, on a real TPM (Microsoft Pluton) and on swtpm |
| **N2** | A Linux kernel module + the TPM, with Secure Boot, kernel lockdown and a signed boot image (UKI) | `n2/` | `n2/demo_vm.sh`, in a QEMU/OVMF VM with Secure Boot and swtpm |
| **N1** | Inside a Trusted Execution Environment (Arm TrustZone + OP-TEE), with a secure audio output | `n1/` | `n1/demo_vm.sh`, in QEMU `virt` with TF-A and OP-TEE |

N3 is only a demonstration. N2 is the most a regular PC can do without extra
hardware. N1 targets phones, cars and embedded boards, which already ship a
TEE. No level asks the listener to buy a chip.

## How it works

- **One encryption, many licences.** Audio is lossless FLAC (the demo song
  takes 19 % of its uncompressed size). Each FLAC frame keeps its header in
  the clear, authenticated, and the rest is encrypted with AES-256-GCM under
  a song key; the kernel module and the trusted application decode it inside
  with their own integer-only FLAC decoder. A licence is that key wrapped with RSA-OAEP for one
  device's public key. The release rules (minimum security level, Bluetooth,
  resale…) are bound to the licence through the OAEP label: change the rules
  and the licence no longer opens.
- **Device keys never leave secure hardware.** On N2 the key lives in the TPM
  and can only be used with a secret S that exists only in kernel memory. On N1
  it lives in OP-TEE's secure storage.
- **Nothing secret crosses into the operating system.** The player only passes
  encrypted data to the kernel module (N2) or the trusted application (N1),
  and gets back at most a status. Decryption, watermarking and audio output
  happen inside.
- **Forensic watermark.** A mark keyed by a per-device secret, which only the
  store and the device's secure environment know (so nobody else can stamp a
  device's mark on other audio), is added to the output, as ±0.75 dB changes in
  the energy of small time-frequency tiles. Tested
  on seven freely licensed recordings of different genres, it survives
  analogue re-recording, MP3 and AAC, Opus down to 32 kbit/s, resampling,
  1 % speed and 3 % tempo changes, cutting the start, equalisation and noise
  (z between 12.7 and 27, against at most ~7 for a device that didn't play
  it; the threshold is 10). In blind listening tests, ±1 dB could be heard
  and ±0.75 dB could not (one listener, a Bluetooth speaker). The kernel module and the trusted application add
  it with integer arithmetic.

### N2 in more detail

- **Closing the boot phase.** In the initramfs, before anything else runs, the
  module unseals S and then extends PCR 11 (`leave-initrd`). After that, S can't
  be unsealed again until the next reboot, not even by root using the TPM
  directly.
- **Updates without losing purchases.** S is sealed with `PolicyAuthorize`.
  An *authority* (in practice, the distribution) approves each signed UKI: its
  PCR 11 value and a version number. These approvals are generic, the same for
  every device, and each device turns them into local approvals signed by its
  own TPM key.
- **Revocation.** A monotonic TPM NV counter is part of every local approval.
  When the authority revokes old versions, the counter goes up and older
  approvals stop working, so rolling back to an old, vulnerable boot image
  doesn't unseal S. This is the approach `canonical/secboot` uses.
- **Encrypted TPM sessions.** Every command that moves a secret uses a salted
  session (ECDH P-256) with parameter encryption, so the bus can't be sniffed.
  The implementation is our own, because distribution kernels don't enable
  `CONFIG_TCG_TPM2_HMAC`.
- **An authenticated TPM.** The salt is encrypted to the TPM's endorsement
  key (EK), and only once its certificate, read from the TPM's NV, chains to
  a TPM manufacturer root compiled into the module. The module checks the
  chain with the kernel's own X.509 parser and keyrings. An attacker
  interposed on the bus can't stand in for the TPM.
- **Firmware updates without losing purchases.** A `dbx` update changes
  PCR 7. Before rebooting, the module re-seals S for the PCR 7 there will be,
  which it computes itself from the firmware's event log and the new `dbx`
  (never from a value user space gives it).
- **Self-approval.** A UKI signed by the foundation, with its version in a
  `.signet` section, can be approved by the device itself: the module checks
  the Authenticode signature and predicts PCR 11 as `systemd-measure` does.
- **Plays well with systemd.** If `systemd-pcrphase` already measures the
  boot phases, the module doesn't repeat them, and refuses to play if
  nobody closed the phase.
- **Platform checks.** The helper raises the lockdown to `confidentiality`.
  Playback only goes to an allow-list of real sound cards (never
  `snd-aloop`). Provisioning is refused when the firmware didn't measure the
  boot.

## What has been shown, and what hasn't

Shown in the demos:

- The song plays only on the device it was sold to.
- These attacks fail:
  - copying the file or the device key to another machine;
  - a modified byte or audio frame, including a frame's clear FLAC header;
  - passing a FLAC release off as uncompressed audio;
  - downgraded rules;
  - a modified kernel module or trusted application;
  - an unsigned boot image, or one the authority didn't approve;
  - disabling Secure Boot;
  - enrolling your own MOK;
  - rolling back to a revoked boot image;
  - deleting and recreating the revocation counter;
  - a TPM without an EK certificate, or from an unknown manufacturer;
  - an interposer on the TPM bus that swaps the EK for its own key, or
    alters a PCR or counter read;
  - booting a UKI that has been revoked in `dbx`;
  - self-approving a UKI signed by another key, or modified;
  - an initramfs that leaves the boot phase open;
  - reading kernel or secure-world memory;
  - recording through a loopback sound card.
- Purchases survive a boot-image update and a `dbx` update.
- Pairing, in the kernel module with two VMs (each with its own TPM): the
  personal key checks that another device is a genuine Signet device before
  copying it a purchase, and the copy is made without the song key leaving
  the kernel and the TPMs. The paired device then plays it with its own
  watermark. When it gives the copy back, it can no longer open it, even
  from a backup of the file, and the key unpairs it with the signed receipt.
- Resale and lending between two people's keys, offline: the seller's key
  checks the buyer's key, and after a sale the seller can no longer play
  the purchase while the buyer can (with their own watermark). A loan expires
  on the borrower's TPM clock and gives the purchase back when it is
  returned. Pairing and transfers need the owner's PIN, which no one can
  test without going through the module, and three wrong PINs lock it.
- Recovery and theft, through the store: with a recovery phrase, the owner
  gets back on a new key what is still theirs (not what they sold, because
  keys sign transfer records that the buyer takes to the store), and the
  store publishes a signed revocation of the lost or stolen key. Keys apply
  it: the list travels with every new purchase, the kernel module checks the
  store's signature with the TPM and never goes back to an older list, and
  then refuses to pair with or sell to a revoked device, and a revoked device
  stops doing either. Attestation goes both ways: a device checks the key
  before receiving anything from it, so it also refuses to receive from a
  revoked key that never loaded the list. A device whose keys were created outside an approved boot (for
  example by root, with a password it knows) is refused. The rest of the
  ownership design (lending, resale, recovery) is in
  [SPEC.md](SPEC.md#13-ownership-personal-key-pairing-and-transfer-draft).

Not shown:

- **Real hardware, mostly.** The N2 TPM core has run on a real TPM (the AMD
  Pluton of a laptop, with its EK verified up to Microsoft's Pluton root):
  provisioning, unsealing, opening a licence, revocation with the real NV
  counter, and the attacks. The kernel module, Secure Boot and N1 still run
  in emulators (QEMU, OVMF, OP-TEE); emulated secure storage uses a fixed
  hardware unique key.
- **Physical attacks** on the TPM or the SoC. (An active attacker on the
  TPM bus is covered: sessions are salted to the certified EK, and PCR and
  counter reads are authenticated.)
- **Protection against digital copies through USB or HDMI.** At N2 the
  module allows the `HDA-Intel` and `USB-Audio` drivers, but a small
  computer posing as a USB sound card, or an HDMI capture device on a
  graphics card's HDMI output (which also uses `HDA-Intel`), receives the
  audio digitally, with the watermark. Only the internal analogue outputs
  can't be captured that way.
- **Protection against kernel bugs and DMA.** At N2 the whole Linux kernel
  is trusted, not only the module: a kernel bug that leaks memory, or a
  device reading memory by DMA without a strict IOMMU, would expose the
  device secret and the song keys.
- **A real secure audio path for N1.** The secure UART stands in for an I2S
  interface assigned to the secure world.
- **Listening tests of the watermark.** It sits about 27 dB below the music,
  but nobody has yet checked by ear that it is inaudible. It also does not
  resist averaging copies from three or more devices, or attacks designed
  against this scheme.
- **Bluetooth with a real headset.** The kernel module can play over
  Bluetooth when the label allows it: it encodes SBC itself (its encoder
  matches BlueZ's libsbc) and sends the A2DP packets, and it refuses virtual
  Bluetooth controllers like it refuses loopback cards. But there is no
  Bluetooth in the test VM, so only the refusals have run in the kernel; the
  player also still lacks the BlueZ endpoint that a headset would talk to.
  (Coexistence with desktop sound servers is done: the player borrows the
  sound card from PipeWire with the D-Bus device reservation protocol,
  tested against the real WirePlumber.)

## Repository layout

| Path | Contents |
|---|---|
| `SPEC.md` | The specification, version 0.1 (draft) |
| `signet/` | The format, the N3 player, the store tools, the watermark and its detector (Python) |
| `demo.sh` | N3 demo (TPM or swtpm) |
| `n2/modulo/` | `signet.ko`: the N2 kernel module and its portable TPM core |
| `n2/arranque/` | `signet-arranque`: what the initramfs runs |
| `n2/firmar_estado.py` | The authority: approve UKIs, revoke old versions |
| `n2/pruebas/` | The same TPM core in user space, tested against swtpm |
| `n2/raices_tpm/` | Public certificates of real TPM vendors (Microsoft Pluton root and intermediates) |
| `n2/pruebas/prueba_tpm_real.sh` | The TPM core against this machine's real TPM |
| `n2/fabricar_tpm.sh` | "Manufactures" a swtpm with a certified P-256 EK, as a TPM vendor would |
| `n2/vm/` | Build and run the Secure Boot VM (shim → UKI) |
| `n1/ta/`, `n1/cliente/` | The OP-TEE trusted application and its normal-world client |
| `n1/vm/` | Build and run the TrustZone VM (TF-A, OP-TEE, U-Boot, Linux) |
| `CONTEXTO.md`, `FASE2.md`, `LEEME.md`, `*/LEEME.md` | Design notes and build guides (Spanish) |

## Running the demos

On every push, GitHub Actions runs the TPM core test against swtpm (21 steps,
including the bus attacks) and the N3 demo
([workflow](.github/workflows/pruebas.yml)). The full N2 demo also runs in
Actions, in an Ubuntu 26.10 container with KVM, on changes to `n2/` and
weekly ([workflow](.github/workflows/n2-vm.yml)); it takes about 6 minutes
there and fails if any expected result is missing or any attack succeeds. The N1 demo
is run by hand.

All on Ubuntu 26.10 (x86-64).

```bash
sudo apt install tpm2-tools swtpm swtpm-tools python3-numpy python3-cryptography libflac14
```

```bash
./demo.sh
```

```bash
n2/pruebas/prueba_nucleo.sh
```

For the N2 VM (needs `qemu-system-x86`, `ovmf`, `shim-signed`, `systemd-boot-efi`
and `systemd-ukify`), see `n2/vm/LEEME.md`:

```bash
n2/vm/construir.sh
```

```bash
n2/demo_vm.sh
```

For the N1 VM (downloads TF-A, OP-TEE and a Linux kernel, about 300 MB), see
`n1/LEEME.md`:

```bash
n1/vm/construir.sh
```

```bash
n1/demo_vm.sh
```

## Licence

Code: [GPL-2.0](LICENSE). The kernel module has to be GPL-2.0 because it uses
GPL-only kernel symbols. The specification, documentation and website:
[CC BY 4.0](LICENSE-docs).
