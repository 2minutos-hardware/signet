# Request for review

Signet is an open format for *owned* music: bought once, played offline on the
buyer's own devices, with no account and no server, hard to share as a file,
and traceable when it leaks. It uses secure hardware that people already have:
the TPM 2.0 in a PC, or the TrustZone TEE in a phone, car or board.

It is a research prototype by one person, with no budget. Before going any
further we would like people who know these areas to look for design
mistakes. **Even an hour on one area helps.** You don't need to read
everything: each section below says what to read and what we would like to
know.

To answer, please [open an issue](https://github.com/2minutos-hardware/signet/issues)
(one per topic is ideal). Short answers like "this is broken because…" or "X
already solves this" are very welcome. If what you found is an attack that works, please
report it privately instead ([SECURITY.md](SECURITY.md)).

## What it claims, and what it doesn't

**Protected against** (from [SPEC §1](SPEC.md#1-goals-and-threat-model)):
copying the file or any key file to another device; modified files, frames
or rules; a modified player, kernel module or trusted application; reading
the song key or the decrypted audio from the operating system, root
included (levels N2 and N1); an unapproved or rolled-back boot image (N2);
a passive or active attacker on the bus between the CPU and the TPM (N2).

**Not protected against:**
- recording what comes out of the speakers, which is unavoidable. Every
  device adds a watermark keyed by a per-device secret, so a leak points at
  the device that played it (the store can compute any device's mark, so it
  does not prove, on its own, who leaked);
- at N2, a digital copy from an output the player cannot tell apart from a
  real one: a USB gadget posing as a sound card, or an HDMI capture device
  (HDMI audio also uses the `HDA-Intel` driver). It still carries the mark;
- at N2, a kernel bug that discloses memory, or DMA without a strict IOMMU:
  the trusted computing base is the whole kernel, not only the module;
- invasive physical attacks on the TPM or the SoC.

**Principle:** all security rests on keys held in hardware; there are no
secret algorithms, and everything is public (code under GPL-2.0, the
specification under CC BY 4.0).

## How it works, in one minute

- A song is encrypted once (AES-256-GCM, per frame, lossless FLAC with each
  frame header in the clear and authenticated). A purchase adds a licence:
  the song key wrapped with RSA-OAEP for one device's key, with the release
  rules (minimum level, Bluetooth allowed, codec, required revocation list)
  bound in through the OAEP label.
- **N3** (user space + TPM) is the baseline. **N2** (Linux kernel module +
  TPM + Secure Boot + lockdown=confidentiality + a UKI) keeps the song key and
  the decrypted audio inside the kernel: user space passes encrypted frames
  and gets back at most a status. **N1** (an OP-TEE trusted application) does
  the same inside TrustZone.
- At N2, the device key D and a signing key K live in the TPM with an
  authValue S, a 32-byte secret that exists only in kernel memory. S is sealed
  in an object O whose policy is `PolicyAuthorize(K)` followed by
  `PolicyPCR(7, 14)`. Boot images are approved by an authority (the
  distribution) for the PCR 11 value they give at `enter-initrd`; each device
  converts an approval into one signed by its own K, with a threshold checked
  against a monotonic NV counter, so old images can be revoked. After
  `leave-initrd`, S can no longer be unsealed until the next boot.
- Ownership: one of your devices acts as your **personal key**. It copies
  purchases to your other devices, and lends or sells them to other people's
  keys, offline, after each side has attested the other with its TPM. The
  store keeps who owns what, recovers purchases with a recovery phrase, and
  publishes a signed list of revoked (lost or stolen) devices that the
  modules enforce.

## What has been tested, and where

- Everything runs in emulators (QEMU, OVMF, swtpm, OP-TEE on QEMU with
  TrustZone). The N2 TPM core has also run on a real TPM (the AMD Pluton of a
  laptop, with its endorsement key verified up to Microsoft's Pluton root).
  The kernel module has not run on real hardware.
- GitHub Actions runs, on every push, the TPM core against swtpm, the
  pairing, transfer and revocation protocol between several TPMs, the FLAC
  decoder, the watermark, the SBC encoder and the N3 demo
  ([workflow](.github/workflows/pruebas.yml)); and the full N2 demo in a VM
  with Secure Boot, the real kernel module and two or three VMs with their
  own TPMs ([workflow](.github/workflows/n2-vm.yml)). The demos print every
  attack they try; none succeeds.

## What we would like you to look at

### 1. The TPM protocol (TPM 2.0 people)

Read: [SPEC §10.3–10.5](SPEC.md#103-authenticating-the-tpm) and
[§13.2](SPEC.md#132-device-attestation). Code: `n2/modulo/signet_tpm.c`.

1. All commands that carry a secret use sessions salted to the EK, after
   verifying the EK certificate chain to a compiled-in manufacturer root
   (in the kernel, with its X.509 parser). PCRs are read through an audit
   session and the counter with owner authorisation. Is that enough against
   an active attacker on the bus? What did we miss?
2. Sealing S with `PolicyAuthorize(K)` + `PolicyPCR(7, 14)`, local approvals
   of `PolicyPCR(11)` + `PolicyNV(C ≤ threshold)` signed by K, and revocation
   by incrementing the NV counter C. Can root, with full access to the TPM
   after boot, get S back? Can old images be brought back?
3. **Attestation for pairing and transfers.** An authValue cannot be
   attested, so we attest *how the keys were created*: the module creates D
   and K while PCR 11 is in an approved `enter-initrd` state, with PCR 11 in
   their creation data, and the other side checks `TPM2_CertifyCreation` of
   both (signed by K), plus `TPM2_ActivateCredential` with the EK to prove K
   is in that TPM. The challenge is MACed with the challenger's S. Attestation
   now goes both ways, and the receiver's attestation names the sender. Is
   "created in an approved boot phase" a sound proxy for "usable only by the
   module"?
4. The ownership state (paired devices, copies, loans, the highest
   revocation list seen) lives in an NV index whose authValue is S, with an
   HMAC keyed by S. Can it be rolled back or forged?
5. The owner's PIN is checked by the module, with waits measured on the TPM
   clock, instead of the TPM's dictionary-attack lockout (which is shared by
   the whole TPM and can be reset by root). Is that reasonable?

### 2. Measured boot (systemd, UKI, Secure Boot people)

Read: [SPEC §10.2](SPEC.md#102-boot-phases),
[§10.5–10.6](SPEC.md#105-approvals-and-revocation). Code:
`n2/arranque/signet_arranque.c`, `n2/modulo/signet_registro.c`,
`n2/modulo/signet_uki.c`.

1. The phase model: S can be unsealed only between `enter-initrd` and
   `leave-initrd` in PCR 11, with the same events systemd uses. If systemd has
   already measured `enter-initrd`, the helper leaves both events to it. Is
   there a way for the booted system to get back to the `enter-initrd`
   state?
2. Re-sealing after a Secure Boot database update: the module replays PCR 7
   from the firmware event log the kernel keeps, checks it gives the real
   PCR 7, and recomputes the `PK`, `KEK`, `db` and `dbx` events with the
   values the firmware holds now. We deliberately do **not** re-seal for a new
   MOK list (PCR 14), because enrolling a MOK is what lets root sign its own
   kernel. SBAT changes are not handled yet. Is the reasoning right?
   And a MOK already enrolled at provisioning: the module replays PCR 14,
   checks that `MokListRT` hashes to shim's `MokList` measurement, and
   refuses any certificate that is not the foundation's or a known shim
   vendor's. Is relying on shim's mirror this way sound?
3. Self-approval: a device may approve a UKI signed by the foundation key,
   computing its PCR 11 at `enter-initrd` from the image the way
   `systemd-stub` measures it. We compared it against real boots with the
   stubs of systemd 255, 257, 261 and 263 (`n2/pruebas/uki/comparar_stub.py`),
   which found three differences we fixed: empty sections, repeated sections
   (255 takes the last, later stubs the first: now refused) and `.ucode`
   (only measured from 256: the stub version is read from `.sdmagic`). Any
   other pitfalls we have not thought of?
4. N2 requires lockdown=confidentiality, raised by the helper in the
   initramfs. Is that sufficient to keep S and the song keys away from root,
   given what still runs as root after boot?

### 3. The kernel module (Linux kernel people)

Read: [FASE2.md](FASE2.md) (in Spanish) and the code in `n2/modulo/`.

1. The module keeps S and the song keys in kernel memory and talks to the
   TPM with `tpm_transmit_cmd`. Is that the right layer? Would this ever be
   acceptable upstream, or as a distribution module?
2. It only plays to ALSA devices whose driver is `HDA-Intel` or `USB-Audio`
   (never `snd-aloop`), and over Bluetooth only to a connected L2CAP channel
   that does not go through a virtual controller. How weak is this filter?
3. It runs non-trivial code on untrusted input in the kernel: a FLAC
   decoder (tested sample by sample against libFLAC), a UKI parser, a replay
   of the firmware event log and the parsing of TPM responses (all fuzzed in
   CI, `n2/pruebas/fuzz/`), a
   fixed-point watermark (matches the Python reference within one LSB) and an
   SBC encoder (same quality as BlueZ's libsbc). Anything that worries you?

### 4. The TEE (OP-TEE people)

Read: [n1/LEEME.md](n1/LEEME.md) (in Spanish), code in `n1/ta/`.

The device key is created in the TA and kept in secure storage; the TA
unwraps the licence, decrypts, decodes FLAC and watermarks, and sends audio
out through the secure UART, which stands in for an I2S interface assigned to
the secure world. Is this a realistic model of a secure audio path on real
SoCs? What would a device certificate for the TA's key look like?

### 5. The watermark (audio and watermarking researchers)

Read: [SPEC §8](SPEC.md#8-watermark), [FASE2.md, «Marca de agua v2»](FASE2.md).
Code: `signet/marca.py` and `n2/modulo/signet_marca.c`; test bench in
`marca/` (it downloads seven freely licensed recordings).

A time-frequency patchwork: in every STFT frame (2048 samples, hop 1024), 32
tiles between ~0.5 and ~6 kHz go up or down by 0.75 dB according to chips
derived from a secret per-device key and the frame number (the store derives
the key from its own secret and gives it to the device wrapped for its TPM
or TEE key, so nobody else can compute a device's mark;
[SPEC §6.4](SPEC.md#64-watermark-key)). Detection searches the
offset over the whole song and the time scale over ±4 % (speed, tempo or
pitch), plus a window-by-window search for time scales that vary. On real
music it survives MP3, AAC, Opus down to 32 kbit/s, resampling, speed, tempo
and pitch changes, cuts, equalisation and noise, and some attacks that know
the scheme (±3 dB random gains on the marked tiles, pitch shifts); speed
jumping by ±5 % every 1.5 s defeats it in 3 of 7 songs (30-second excerpts).
Collusion is the weak point: averaging two copies is still detected,
averaging three defeats it in 5 of 7 songs. The strength comes from blind
listening tests by one listener on a Bluetooth speaker (±1 dB was heard,
6 of 7 right; ±0.75 dB was not, 3 of 7). How audible is ±0.75 dB with good
headphones? What are the obvious attacks we have not tried? Which
collusion-secure code would you use with a scheme like this?

## Known gaps

- No real hardware beyond the TPM core; the watermark has only been
  listened to by one person on a Bluetooth speaker; and it does not resist
  collusion of several devices (averaging three copies usually removes it).
- At N2, USB and HDMI outputs allow a digital copy (with the watermark); they
  should probably be allowed only when the label permits digital outputs, as
  Bluetooth is.
- The kernel code that parses untrusted input (FLAC frames, the UKI for
  self-approval, the records that come through ioctls, the firmware event
  log and TPM responses) is fuzzed in CI for one minute per harness
  (`n2/pruebas/fuzz/`). The first runs found two out-of-bounds reads in the
  UKI parser (now fixed); longer runs and more harnesses would be welcome.
- At N1, no device attestation and no real secure audio path.
- Bluetooth at N2 has only been tested outside the kernel (there is no
  Bluetooth in the test VM), and the player does not yet register an A2DP
  endpoint with BlueZ.
- An SBAT policy change (after a shim update) still locks the device's
  secret: the device has to be provisioned again and its purchases recovered
  through the store.
- A receiver that has never seen a revocation list as new as the revocation
  can still be sold to by a stolen key, offline.
- Label keys and device keys are not distributed or revoked in any standard
  way yet ([SPEC §14](SPEC.md#14-not-yet-specified)).
- The module accepts revocation lists from a single store, and recovery
  depends on the store that made the sale: if it closes, its purchases can
  no longer be recovered ([SPEC §14](SPEC.md#14-not-yet-specified)).

## Running it

On Ubuntu 26.10 (x86-64), the core test and the N3 demo need no special
hardware:

```bash
sudo apt install tpm2-tools swtpm swtpm-tools python3-numpy python3-cryptography libflac14
```

```bash
./demo.sh
```

```bash
n2/pruebas/prueba_nucleo.sh
```

```bash
n2/pruebas/prueba_emparejar.sh
```

The N2 VM and the N1 VM are described in [README.md](README.md#running-the-demos).

Thank you.
