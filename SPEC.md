# Signet specification, version 0.1 (draft)

**Status:** draft for discussion, 30 November 2026. It describes what the
research prototype in this repository implements, so that others can review
it, implement it and say where it is wrong. Nothing here has been
security-reviewed yet. Formats will change before 1.0.

**Licence:** CC BY 4.0 (see `LICENSE-docs`). The reference code is GPL-2.0.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Integers
are big-endian unless stated otherwise. `H(x)` is SHA-256. `||` is
concatenation. Field names in the file header are normative as written: in
v0.1 they are in Spanish, as in the prototype.

## Contents

1. [Goals and threat model](#1-goals-and-threat-model)
2. [Roles](#2-roles)
3. [Security levels](#3-security-levels)
4. [The `.signet` file](#4-the-signet-file)
5. [Rules record (SGR1)](#5-rules-record-sgr1)
6. [Device key, device ID and licence](#6-device-key-device-id-and-licence)
7. [Audio frames](#7-audio-frames)
8. [Watermark](#8-watermark)
9. [Player requirements (all levels)](#9-player-requirements-all-levels)
10. [Level N2 profile: TPM and measured boot](#10-level-n2-profile-tpm-and-measured-boot)
11. [Level N1 profile: TEE](#11-level-n1-profile-tee)
12. [Security considerations](#12-security-considerations)
13. [Ownership: personal key, pairing and transfer (draft)](#13-ownership-personal-key-pairing-and-transfer-draft)
14. [Not yet specified](#14-not-yet-specified)
15. [Test vectors](#15-test-vectors)

## 1. Goals and threat model

Signet is a format for *owned* music: bought once, played offline on the
buyer's devices with no account, hard to share as a file, and traceable when
it leaks.

- **Protected against:** copying the file or any key file to another device;
  modified files, frames or rules; a modified player, kernel module or trusted
  application; reading the song key or the decrypted audio from the operating
  system (at N2 and N1); an unapproved or rolled-back boot image (N2); a
  passive or active attacker on the bus between CPU and TPM (N2).
- **Not protected against:**
  - recording what comes out of the speakers. That is unavoidable, so every
    device marks its output (section 8), and a leak points at the device that
    played it (it does not prove, on its own, who leaked it);
  - a digital copy taken from an output that the player cannot tell apart
    from a real one: at N2, a USB "sound card" that is really a computer
    (a USB gadget), or an HDMI capture device (see 9 and 12). Such a copy
    still carries the watermark;
  - at N2, a bug in the Linux kernel that lets an attacker read kernel
    memory, or a device that reads memory by DMA where the IOMMU does not
    stop it: the whole kernel is in the trusted computing base, not only the
    module;
  - invasive physical attacks on the TPM or SoC.
- **Principle:** security rests on keys held in hardware the user already
  has (a TPM 2.0 or a TrustZone TEE), never on secret algorithms. Everything
  in this document is public.

## 2. Roles

| Role | Holds | Does |
|---|---|---|
| **Label** | the content key of each song; an Ed25519 signing key | encrypts each song once; signs every file it publishes |
| **Store** | access to the label's content keys (in an HSM) | adds a licence for the buyer's device |
| **Device** | a device key that never leaves its TPM or TEE | plays licences sealed to it, at its security level |
| **Foundation** | the signing key for the player code | signs the N2 kernel module and boot images (as a Secure Boot MOK) and the N1 trusted application |
| **Authority** (N2) | an RSA-2048 signing key | approves boot images and revokes old ones; usually the operating-system distribution |
| **TPM manufacturer** (N2) | a certificate authority | certifies each TPM's endorsement key (EK) at the factory |

## 3. Security levels

| Level | Where the song key and the decrypted audio live | Code |
|---|---|---|
| **N1** | inside a Trusted Execution Environment, with the audio output owned by the secure world | `2` |
| **N2** | inside an operating-system kernel, with a TPM 2.0, Secure Boot, kernel lockdown (`confidentiality`) and a measured, approved boot image | `1` |
| **N3** | in a user-space process with a TPM (demonstration only) | `0` |

A release states a minimum level (section 5). A player MUST refuse a licence
whose minimum level is higher than its own.

## 4. The `.signet` file

A `.signet` file contains data only, never executable code.

```
magic           8 bytes   "SIGNET" 0x00 0x01
header_len      u32
header          header_len bytes, UTF-8 JSON (4.1)
frame_count     u32
frame_count times:
  frame_len     u32
  frame         frame_len bytes (section 7)
sig_len         u16
signature       sig_len bytes: Ed25519 signature by the label over
                H(everything from magic to the last frame, inclusive)
```

The JSON header MUST be serialised with sorted keys and without ASCII
escaping (`json.dumps(..., ensure_ascii=False, sort_keys=True)` in the
reference code), although readers only need the exact bytes, which the
signature covers.

### 4.1 Header

```json
{
  "formato": "signet",
  "version": "0.2",
  "audio": {
    "codec": "flac",
    "frecuencia": 44100,
    "canales": 2,
    "muestras_por_trama": 4410,
    "muestras": 529200
  },
  "metadatos": { "titulo": "…", "artista": "…" },
  "reglas": { "nivel_minimo": "N2", "transferible": false, "bluetooth": true },
  "licencia": {
    "dispositivo": "6006d2ee040edd70",
    "esquema": "RSA-OAEP-SHA256 con etiqueta = reglas (TPM 2.0)",
    "clave_envuelta": "<base64>"
  }
}
```

| Field | Meaning |
|---|---|
| `version` | the header version written by the reference code; v0.1 of this document describes header version `"0.2"` |
| `audio.codec` | `flac`: FLAC, 16 bits per sample, one complete FLAC frame per `.signet` frame (7.2); or `pcm_s16le`: signed 16-bit little-endian PCM, channels interleaved (7.1) |
| `audio.frecuencia` | sample rate in Hz, 8000 to 192000 |
| `audio.canales` | 1 to 8 |
| `audio.muestras_por_trama` | samples per channel in each frame (the last one may be shorter); at most 4608 for `flac` |
| `audio.muestras` | total samples per channel |
| `reglas.nivel_minimo` | `"N3"`, `"N2"` or `"N1"` |
| `reglas.transferible` | reserved for lending and resale (not implemented) |
| `reglas.bluetooth` | whether the release may play over Bluetooth outputs |
| `licencia.dispositivo` | the device ID (6.2) the licence is for |
| `licencia.clave_envuelta` | the wrapped content key (6.3), base64 |
| `licencia.marca` | the buying device's watermark key, wrapped for it (6.4), base64 |
| `reglas.revocaciones` | optional: the version of the store's revocation list the purchase requires (13.6) |
| `revocaciones` | optional: that list (SGD1), base64 |

The label signs the whole file, licence included, so the store signs on the
label's behalf (or holds a label-delegated key). Players MUST verify the
signature with the label's public key before playing and MUST refuse a file
whose signature does not verify. How players obtain and trust label keys is
not specified in v0.1 (section 14).

## 5. Rules record (SGR1)

The rules that a secure player enforces are a fixed 24-byte record derived
from the header. It is not stored in the file: the player rebuilds it.

```
offset size field
0      4    magic "SGR1"
4      1    record version = 1
5      1    minimum level: 0 = N3, 1 = N2, 2 = N1
6      1    flags: bit 0 = transferable, bit 1 = Bluetooth allowed,
            bit 2 = codec is flac (otherwise pcm_s16le); bits 3-7 = 0
7      1    channels
8      4    sample rate (Hz)
12     4    samples per channel per frame
16     4    frame count
20     4    minimum revocation list version (13.6), 0 if none
```

The rules are bound to the licence through the OAEP label (6.3). Changing
any rule, for example lowering the minimum level, changes the label, and the
device's TPM or TEE then refuses to unwrap the licence. A secure player MUST
refuse a record with an unknown magic or version, a level above 2, a reserved
flag set, or values outside the ranges in 4.1. Because the codec is a flag,
a FLAC release cannot be passed off as PCM, or the other way round, without
the licence failing to open.

## 6. Device key, device ID and licence

### 6.1 Device key

Each device has an **RSA-2048 decryption key with e = 65537**, generated
inside its TPM (N2, N3) or TEE (N1). The private part MUST NOT leave that
hardware in clear. At N2 its use is also authorised by a secret that only the
kernel holds (10.4).

### 6.2 Device ID

`ID = lowercase hex of the first 8 bytes of H(DER SubjectPublicKeyInfo of the
device public key)`: 16 characters. It names the device in licences and in
the watermark.

### 6.3 Licence

```
content_key  32 random bytes chosen by the label, one per song
rules        the SGR1 record (section 5) for this file
oaep_label   lowercase hex of the first 16 bytes of H(rules), followed by
             one 0x00 byte (33 bytes; TPMs require the terminating zero)
licence      RSA-OAEP(device public key, content_key,
                      hash = SHA-256, MGF1 with SHA-256, label = oaep_label)
```

The song's audio is encrypted once. Selling it to another device only adds
another licence; the frames do not change.

### 6.4 Watermark key

Each device has a secret **watermark key** `W` (32 bytes), from which its
watermark chips are derived (section 8). If the chips came from the public
device ID, anyone could stamp any device's mark on any audio: the mark could
detect, but not attribute, and it could be used to frame someone. So:

```
W          = HMAC-SHA256(store watermark secret, "signet-marca" || ID)
delivery   = RSA-OAEP(device public key, W, hash = SHA-256,
                      MGF1 with SHA-256, label = "signet-marca" || 0x00)
```

Only the store (which holds the secret, and can recompute any device's `W`
to detect a leak) and the device's secure environment (which unwraps the
delivery with D) know `W`. The store includes the delivery for the buying
device in every licence (`licencia.marca`), and gives it on request for any
device public key, since it is useless to anyone else; devices that receive
purchases from a personal key rather than from the store get it this way,
once. At N2 and N1, players MUST refuse to play without a delivery that
their device key unwraps to 32 bytes, so the mark cannot be suppressed or
replaced. At N3, `W` is visible to the device's owner. The store itself can
compute any device's mark, so a mark points at a device but does not prove,
on its own, that its owner leaked the recording.

## 7. Audio frames

All frames use AES-256-GCM with `content_key` and a 12-byte random nonce,
unique per frame. The frame index, as u32 starting at 0, is always part of
the additional authenticated data (AAD).

A player MUST decrypt frames in order and MUST stop at the first frame that
fails authentication, so frames cannot be modified, dropped or reordered.

### 7.1 `pcm_s16le`

Each frame is `nonce (12) || ciphertext || tag (16)`, with AAD = the frame
index. The plaintext is `muestras_por_trama` samples per channel of
interleaved `pcm_s16le` (the last frame may be shorter).

### 7.2 `flac` (selective encryption)

Each `.signet` frame carries one complete FLAC frame (RFC 9639, section 9),
16 bits per sample, with the channels, sample rate and block size of the
header and rules. The FLAC frame header, from the sync code up to and
including its CRC-8, stays in the clear; the rest of the FLAC frame (the
subframes, padding and CRC-16) is encrypted:

```
nonce (12) || h (u8) || FLAC frame header (h bytes) || ciphertext || tag (16)
AAD = frame index (u32) || FLAC frame header
```

`h` is between 6 and 16. The clear header lets tools see the stream
structure (block size, sample rate, channels, frame number) without the
audio, as CENC subsample encryption does; being in the AAD, it cannot be
changed. No `STREAMINFO` is stored: its values are in the header and rules,
and its MD5 of the audio is not wanted.

At N2 and N1, the FLAC frame MUST be decoded inside the kernel module or
the trusted application, after decryption and before the watermark, since
decoding it elsewhere would expose the audio. The secure player MUST refuse a
frame whose FLAC header does not match the rules (sample rate, channels, 16
bits), whose block size differs from `muestras_por_trama` (except in the last
frame, where it may be smaller), whose CRC-8 or CRC-16 is wrong, or whose
decoded samples do not fit in 16 bits. The reference decoder
(`n2/modulo/signet_flac.c`) supports all of 16-bit FLAC: constant, verbatim,
fixed and LPC subframes, Rice and Rice2 residuals with escape codes, wasted
bits and the three stereo decorrelation modes, with integer arithmetic only.

## 8. Watermark

Before the audio leaves the secure environment, the player adds a mark
derived from its device ID. It is a patchwork in time-frequency tiles: the
energy of small tiles of the spectrum goes up or down by 0.75 dB according to
the device's chips. Because it lives in the energy of wide bands, not in the
samples, it survives lossy compression, resampling, analogue re-recording and
changes of speed or tempo of a few per cent; and because the chips depend on
the frame number, it can be found in any excerpt of the song.

**Chips (normative).** Frame `k` (counted from 0 at the start of the song)
has 32 chips: bit `t` (0 to 31, most significant bit of the first byte
first) of `H("signet-marca3" || W || u32(k))`, where `W` is the device's
32-byte watermark key (6.4). A 1 means up, a 0 down.

**Embedding (normative).** The audio is analysed with a short-time Fourier
transform of `N = 2048` samples, hop `H = 1024` and window
`w(n) = sin(π n / N)`; frame `k` covers samples `[k·H − N, k·H)` of the song
(zeros before its start). In every frame and channel, bins `24 + 8t` to
`31 + 8t` (tile `t`; about 0.5 to 6 kHz at 44.1 kHz) are multiplied by
`10^(±0.75/20)` according to chip `t`, the frame is resynthesised with the same
window, and frames are overlap-added. All channels carry the same chips.
Equivalently, the player adds to the audio the overlap-added difference
`w · IFFT((g − 1) · FFT(w · x))`. The output may be delayed: the reference
kernel and TA implementation works in integers, delays the output by `N`
samples and flushes the last `N` at the end of the song; it matches the
floating-point reference within one LSB. On the test music the mark sits
about 29 dB below the music, as a small change of level in narrow bands
rather than as added noise.

The strength of 0.75 dB comes from blind listening tests (ABX-style: for
each of the seven songs, which of two 20-second excerpts carries the mark),
by one listener on a Bluetooth speaker: at ±1 dB, 6 of 7 right (the mark
was heard, as a slight loss of definition); at ±0.75 dB, 3 of 7; at
±0.5 dB, 4 of 7 (chance). Tests with good headphones and more listeners
are still needed (section 14); `marca/escuchar.py` generates them.

**Detection (informative).** The store computes the candidate devices'
watermark keys (6.4), takes the log-energy of each tile in the
recording, removes what changes slowly or is common to all tiles (the music),
and correlates it with each candidate's chips, searching the offset over the
whole song and the time scale over ±4 % (speed changes, which scale time and
frequency; tempo changes, which scale only time; and pitch changes, which
scale only frequency). `z` is the normalised maximum of the correlation. A
second search handles time scales that vary along the recording: each window
of about 3 s gets its own offset and scale (up to ±6 %), and dynamic
programming finds the best chain of windows that advances through the song
at a consistent rate; its score is calibrated on foreign keys to the same
scale as the first search, and the larger of the two is reported. Calibrated on real music, a device that did not play the
recording reaches `z ≈ 6–7` at most; extrapolating that distribution to a
million candidate devices gives about 8.3, so the reference detector reports
a match above `z = 10`.

Results on 30-second excerpts of seven freely licensed recordings (rock,
orchestra, piano, pop with vocals, jazz, hip hop, electronic;
`marca/banco.py`): every one is detected (z between 21 and 27) unaltered,
after a simulated analogue re-recording, MP3 at 64 and 128 kbit/s, AAC
128 kbit/s, Opus 32 and 64 kbit/s, Vorbis, resampling to 22.05 kHz, a 1 %
speed change, a 3 % tempo change, cutting the first 10 seconds, equalisation,
dynamic range compression, downmixing to mono, noise at 20 dB SNR (lowest
z, 12.7), and MP3 after re-recording.

Attacks that know the scheme (`marca/banco.py --dedicados`): random gains of
up to ±3 dB on every marked tile, aligned with the watermark's own grid
(which costs the attacker more quality than the watermark itself: 20.4 dB
SNR against 28.5 dB), leave z almost unchanged (≥ 20.4). Pitch shifts of
+2 % and −3 % without tempo changes are detected in 7 of 7 songs
(z ≥ 17.9). Speed changes of ±5 % that jump every 1.5 s are detected in 4
of 7 (z 7.7 to 10.9), and a slow ±2 % "wow" in 6 of 7 (z 9.5 to 13.8).

Collusion is the weak point. Averaging two copies from different devices
identifies both (z ≥ 11.2); averaging three identifies all three in only 2
of 7 songs; the median of three, in 2 of 7; keeping the minimum energy of
each tile among three copies, in 6 of 7; the average of five, in none.

These figures are for 30-second excerpts: z grows roughly with the square
root of the length (one recording gave 31.7 at 30 s and 56 at 90 s at
±1 dB), so a whole song resists piecewise speed changes and collusion
better, but a group of several devices can still remove the watermark.
(At ±1 dB, which was audible, every attack above except collusion of three
or more copies was detected in 7 of 7 songs.) Resisting collusion needs collusion-secure codes (for example,
Tardos codes) and is left for later (section 14).

## 9. Player requirements (all levels)

A conforming player:

1. MUST verify the file signature (section 4) and refuse files it cannot
   verify.
2. MUST rebuild the rules record from the header (section 5) and refuse
   releases whose minimum level is above its own.
3. MUST unwrap the licence and decrypt frames only inside its secure
   environment (TPM plus kernel at N2, TEE at N1). At N2 and N1, the content
   key and the decrypted audio MUST NOT be exposed to the operating system or
   to user space; the interface towards applications returns at most a
   status, such as "playing" or "refused".
4. MUST apply the watermark (section 8) before any output.
5. MUST only send audio to outputs it can vouch for, and MUST NOT send it to
   virtual or loopback devices. The N2 reference module only allows the ALSA
   drivers `HDA-Intel` and `USB-Audio`. That is a weak filter: it looks at the
   driver, not at what consumes the samples. A USB gadget (a small computer
   presenting itself as a USB sound card) passes as `USB-Audio`, and the HDMI
   and DisplayPort outputs of a graphics card also use `HDA-Intel`, so a
   cheap HDMI capture device gets the audio digitally. Only the analogue
   outputs of the internal codec cannot be captured digitally without
   opening the hardware. Treating USB and HDMI outputs like Bluetooth (only
   if the rules allow digital outputs) is not specified yet (section 14).
6. MAY send audio to Bluetooth (A2DP) only if the rules allow it
   (`bluetooth`), and then MUST encode it inside the secure environment and
   MUST NOT use a virtual controller (`hci_vhci`). At N2 the reference module
   takes the connected L2CAP audio channel (from BlueZ's
   `MediaTransport1.Acquire`), encodes SBC itself (8 subbands, 16 blocks,
   loudness, joint stereo or mono, bitpool 53 by default) and sends the A2DP
   media packets (RTP header, frame count, SBC frames, up to the channel MTU),
   paced to at most 150 ms ahead of real time. Anything that can act as a
   headset receives SBC: a lossy digital copy, watermarked. That is why the
   label decides, and why a virtual controller, with which root could make a
   fake headset in software, is refused like a loopback sound card.

## 10. Level N2 profile: TPM and measured boot

### 10.1 Platform requirements

- TPM 2.0 with an active SHA-256 PCR bank.
- An **ECC NIST P-256 endorsement key** created with the TCG EK Credential
  Profile low-range template L-2 (section 10.3), with its certificate in NV
  index `0x01C0000A`. Any intermediate CA certificates that the TPM holds are
  read from `0x01C00100` onwards, one per index (this is how Microsoft Pluton
  stores its chain, for example).
- UEFI Secure Boot enabled. In the reference setup, shim loads a Unified
  Kernel Image (UKI) signed by the foundation, whose key is enrolled as a MOK.
- The UKI is built with `systemd-stub`, which measures its sections into
  PCR 11.
- The kernel runs with lockdown in `confidentiality` mode. In any other mode
  the module declares itself N3.
- The Signet kernel module, signed by the foundation, is loaded from the
  initramfs before anything else runs.

### 10.2 Boot phases

The initramfs helper extends PCR 11 with `H("enter-initrd")` before using
the module, and with `H("leave-initrd")` when it has finished (the same
events that systemd uses). Between those two events the device secret S can
be unsealed; after `leave-initrd` it no longer can, until the next boot.

If PCR 7, 11 or 14 reads as all zeros at that point, the firmware did not
measure the boot. The module MUST then refuse to provision or unseal, and
the boot SHOULD be retried.

If `systemd-pcrphase` has already measured `enter-initrd` (its log,
`/run/log/systemd/tpm2-measure.log`, says so), the helper MUST NOT extend it
again, and `leave-initrd` is left to systemd as well: extending them twice
would break both the approval and systemd's own PCR 11 predictions. The
module records PCR 11 at `enter-initrd` and refuses to play while it is
unchanged, because that would mean nobody closed the phase.

The kernel lockdown is raised to `confidentiality` by the helper (writing to
securityfs, where it can only go up), so the UKI command line need not ask
for it.

### 10.3 Authenticating the TPM

All TPM commands that carry a secret (S, the content key) use sessions that
are salted, HMAC-authenticated and parameter-encrypted (AES-128-CFB). The
salt is encrypted to the **EK**, never to a key whose origin is unknown.

Before opening the first salted session, the module:

1. creates the EK with `TPM2_CreatePrimary` in the endorsement hierarchy,
   with this template: type ECC, nameAlg SHA-256, attributes `0x000300B2`
   (fixedTPM, fixedParent, sensitiveDataOrigin, adminWithPolicy, restricted,
   decrypt), authPolicy
   `837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA`,
   symmetric AES-128-CFB, scheme NULL, curve NIST P-256, KDF NULL, and a
   unique field of 32 + 32 zero bytes;
2. reads the EK certificate from `0x01C0000A` and the intermediates that
   `TPM2_GetCapability(TPM_CAP_HANDLES)` lists from `0x01C00100` onwards (up
   to four), with `TPM2_NV_Read` and the index's empty authorisation;
3. verifies the chain up to one of the **TPM manufacturer roots compiled into
   the module**, adding any intermediates that are not in the TPM and are
   supplied from disk (they need not be trusted, since they are verified like
   the rest; an AMD Pluton, for example, needs AMD's intermediate and
   Microsoft's Pluton Policy CA A). The reference module uses the kernel's X.509 parser and a
   keyring restricted with `key_or_keyring:<roots>:chain`;
4. checks that the certified key is P-256 and equals the EK the TPM
   returned.

From then on, every salted session reloads the EK and checks that it is the
same key before using it. If there is no certificate, the chain does not
verify, or the keys differ, the module refuses to work. An attacker on the
bus cannot substitute a key of their own, and cannot use another genuine
TPM to decrypt the salt either: an EK is a restricted decryption key, and a
TPM does not perform ECDH with it on request.

### 10.4 Objects

| Object | Definition |
|---|---|
| **S** | 32 random bytes generated by the module at provisioning; the last bit is forced to 1 (TPMs strip trailing zeros from authorisation values). Lives only in kernel memory and inside O. |
| **P** | the storage primary: ECC P-256 in the owner hierarchy, restricted decryption, AES-128-CFB, attributes `0x00030472`, empty auth and policy. Deterministic, recreated on every use. |
| **D** | device key: RSA-2048 decryption key, attributes fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, decrypt; authValue = S. |
| **K** | device signing key: RSA-2048, RSASSA-SHA256, authValue = S. Signs local approvals (10.5). |
| **C** | revocation counter: NV index `0x0181A110`, type counter, attributes authWrite, ownerRead, noDA, authValue = S. Its value right after provisioning is the **base**. |
| **O** | a sealed data object under P containing `S || u64(base)`, attributes fixedTPM, fixedParent, noDA, with authPolicy = `PolicyAuthorize(K, policyRef empty)` then `PolicyPCR(SHA-256: 7, 14)` at their values at provisioning time. |

The public and private blobs of D, K and O are stored on disk in the
device's directory. They are encrypted by the TPM and useless without it.

PCR 7 records the Secure Boot state and keys. PCR 14 records shim's MOK list.
Both are fixed for the life of a provisioning (re-sealing after `dbx`
updates is in section 10.6).

Before provisioning, the module MUST check the MOK list, because whoever
holds the private key of an enrolled MOK can sign a kernel module that reads
S, and O would be sealed with that MOK in PCR 14. shim measures in PCR 14 an
`EV_IPL` event described as `MokList` whose digest is the SHA-256 of exactly
what it mirrors into `MokListRT` (and `MokListRT1`, ... when it does not fit):
its built-in vendor certificates followed by the MOKs the user enrolled. The
module replays PCR 14 from the firmware event log and checks it against the
real PCR 14, checks that the SHA-256 of `MokListRT` is the measured digest,
and refuses to provision if the list holds any X.509 certificate other than
the foundation's or a known shim vendor certificate (by SHA-256; currently
Canonical's and Debian's), or any entry other than X.509 certificates and
SHA-256 binary hashes. With no shim (PCR 14 all zeros and no `MokList`
event) there are no MOKs to check. The kernel, initramfs and command line are not
pinned directly: the boot image is pinned through PCR 11 and approvals.

### 10.5 Approvals and revocation

The authority approves boot images, not devices. Every message it signs is
`RSASSA-PKCS1-v1_5-SHA256` with its RSA-2048 key (e = 65537), over the
hash of the message given below. Its public key is compiled into the module.

**Generic approval, SGA1 (296 bytes), from the authority:**

```
"SGA1" || pcr11 (32) || version u32 || signature (256)
message = "signet-aprobacion" || pcr11 || version
```

`pcr11` is the value PCR 11 will have after `enter-initrd` when booting that
UKI, which can be predicted with `systemd-measure`. Versions increase with
each release.

**Local approval, SGL1 (300 bytes), made by each device:**

```
"SGL1" || pcr11 (32) || threshold u64 || signature by K (256)
approved policy  A = PolicyPCR(SHA-256: 11, H(pcr11))
                     then PolicyNV(C, operand = u64(threshold), offset 0,
                                   operation UNSIGNED_LE)
K signs          H(A)            (the aHash of PolicyAuthorize with an empty policyRef)
threshold        = base + version
```

With S loaded, the module checks a generic approval's signature
(`TPM2_VerifySignature` on the authority key loaded with
`TPM2_LoadExternal`) and converts it into a local one. This happens in the
initramfs for approvals that arrive with an update, or on the running system
before rebooting into a new UKI. To unseal S, the module builds the policy
session from the actual state: `PolicyPCR(11)`, `PolicyNV(C ≤ threshold)`,
`PolicyAuthorize` with the ticket for K's signature, then `PolicyPCR(7, 14)`.
It then calls `TPM2_Unseal` with the response encrypted.

**Revocation, SGV1 (264 bytes), from the authority:**

```
"SGV1" || until u32 || signature (256)
message = "signet-revocacion" || until
```

It revokes every version below `until`. The module MUST only apply it from a
boot whose approval has version ≥ `until`, and applies it by incrementing C
up to `base + until` (C never goes down). Local approvals with a lower
threshold then fail `PolicyNV`. NV counters are monotonic even if deleted and
re-created, so rolling back is impossible.

The module never signs the post-`leave-initrd` state. Approving it would
reopen S to anything that runs after the initramfs.

**Self-approval.** A device MAY also approve a UKI by itself, with no SGA1
record: the UKI must carry an Authenticode signature by the foundation key
compiled into the module, and a `.signet` section containing
`version=<decimal>`. With S loaded, the module:

1. computes the UKI's Authenticode SHA-256 hash and checks that the PKCS#7
   signature (`SpcIndirectDataContent`) covers exactly that hash and chains
   to the foundation certificate;
2. computes the PCR 11 value at `enter-initrd` as `systemd-stub` measures
   it: for each non-empty section present, in the order `.linux`, `.osrel`,
   `.cmdline`, `.initrd`, `.ucode`, `.splash`, `.dtb`, `.uname`, `.sbat`,
   `.pcrpkey`, an extend with `H(name || 0x00)` and another with
   `H(first VirtualSize bytes of the section)`, then `H("enter-initrd")`.
   Section names compare up to the first NUL. `.ucode` counts only if the
   stub is version 256 or later, read from the stub's `.sdmagic` section
   (`LoaderInfo: systemd-stub <version>`), which the signature covers.
   The module refuses the UKI if: a measured section appears more than once
   (systemd 255 measures the last one, later stubs the first); a section's
   VirtualSize exceeds its raw size; the stub version cannot be read; or it
   has `.profile`, `.dtbauto`, `.hwids` or `.efifw` (the stub picks among
   them at boot);
3. signs the local approval SGL1 for that PCR 11 with threshold
   `base + version`.

The `.signet` section is covered by the signature but not measured, so it
does not change PCR 11.

These rules were checked by booting: `n2/pruebas/uki/comparar_stub.py`
builds normal and unusual UKIs (repeated sections, junk after the NUL in a
name, empty sections, a section table in a different order from the file,
non-zero padding, upper-case names, `.ucode`, `.hwids`, `.profile`) with the
stubs of systemd 255, 257, 261 and 263, boots each in QEMU with OVMF and a
software TPM, and reads PCR 11. For every UKI the module accepts, the value
is exactly the one the stub left.

### 10.6 Re-sealing after a Secure Boot database update

An update of `dbx`, `db`, `KEK` or `PK` (for example, a revocation, or the
renewal of Microsoft's certificates in 2023) changes PCR 7 at the next boot,
and O would no longer unseal.
Before rebooting, with S loaded, the module re-seals S for the PCR 7 that
there will be. It MUST NOT take that value from user space; it computes it:

1. it replays PCR 7 (SHA-256 bank) from the firmware's TCG event log kept by
   the kernel, and checks that the result equals the current PCR 7;
2. it checks that the policy computed in software for the current PCR 7 and
   14 equals O's authPolicy;
3. it reads the current `PK`, `KEK`, `db` and `dbx` from the firmware
   (runtime services) and, for those that differ from what was measured at
   boot, replays the log again with their events
   (`EV_EFI_VARIABLE_DRIVER_CONFIG`, digest of the whole
   `UEFI_VARIABLE_DATA`) recomputed for the new contents;
4. it creates O' with the same contents as O and the policy for the
   predicted PCR 7 and the current PCR 14.

The firmware only accepts `db` and `dbx` updates signed with a KEK, `KEK`
updates signed with the PK and `PK` updates signed with the old PK, so root
cannot make the module seal S to a PCR 7 of its choosing. At the next boot
the helper tries O and then O'; if O' opens S, it replaces O.

Two other changes are deliberately not handled this way:

- **PCR 14 (shim's MOK list).** Enrolling a MOK is exactly what lets root
  sign its own kernel or module, so the module MUST NOT re-seal S for a new
  MOK list: with a user-enrolled MOK the platform cannot be N2. Removing the
  MOK restores PCR 14, and O opens again. A MOK enrolled before provisioning
  is refused at provisioning (10.4). (So, for example, signing DKMS modules
  with a local MOK, as Fedora users do for NVIDIA or VirtualBox, is not
  compatible with N2.)
- **SBAT policy in PCR 7.** shim updates `SbatLevel` at boot from its own
  built-in revocations, so the new value is not in the firmware until after
  the reboot. Predicting it means reading the new shim's `.sbatlevel` section
  and the SBAT policy, and checking that the change only makes SBAT stricter
  (a looser SBAT would let an older, vulnerable boot loader run). Not
  specified yet (section 14).

### 10.7 Kernel module interface (informative)

The reference module exposes `/dev/signet` with these ioctls:

- `ESTADO`: level, whether S is loaded, phase, measurement state, device ID
  and a reason string;
- `ENTRAR`: extend `enter-initrd`; `ENTRAR_SYSTEMD`: the same when systemd
  has already measured it;
- `APROVISIONAR`: create C, D, K and O and return their encrypted blobs;
- `CARGAR`: unseal S with a local approval;
- `CONVERTIR`: generic approval to local approval;
- `REVOCAR`: apply an SGV1 record;
- `RESELLAR`: return O' for the PCR 7 after a `dbx` update (10.6);
- `APROBAR_UKI`: self-approve a UKI signed by the foundation (10.5);
- `IDENTIDAD`, `RETO`, `ATESTAR`, `COPIAR`: pairing (13.2, 13.3);
- `CERRAR`: extend `leave-initrd`;
- `ABRIR`: D's blobs, the licence, the rules and the ALSA output, or a
  connected L2CAP channel for Bluetooth (9, item 6).
- `REVOCACIONES`: the store's revocation list (13.6), kept until reboot.

After `ABRIR`, encrypted frames are written with `write()` and played
directly by the kernel through ALSA. On a desktop the sound server (PipeWire,
PulseAudio) holds the ALSA device, so the player first asks for it with the
D-Bus device reservation protocol (`org.freedesktop.ReserveDevice1.AudioN`,
as JACK does), keeps answering "no" to release requests while playing, and
gives it back after closing the device. No ioctl returns S, the content key or
decrypted audio.

## 11. Level N1 profile: TEE

- The player is a trusted application (TA) for a GlobalPlatform TEE (the
  reference uses OP-TEE), signed by the foundation. The TEE MUST refuse TAs
  signed with any other key.
- The device key (6.1) is generated inside the TA and kept in the TEE's
  secure storage, which is bound to the chip. Only its modulus is exported.
- The TEE's random number generator MUST be seeded from a hardware entropy
  source: the Arm RNDR instruction (FEAT_RNG), an SMCCC TRNG or a SoC TRNG.
  OP-TEE's fallback seed on platforms without one is a boot timestamp, which
  can repeat between boots and produce the same device key twice. The
  reference build refuses to boot without FEAT_RNG.
- The audio output MUST belong to the secure world, for example an I2S/SAI
  controller assigned to the secure world through the TrustZone protection
  controller, followed by the DAC. The reference runs in QEMU and uses the
  secure UART as a stand-in.
- The normal world only passes encrypted frames and receives status codes.

## 12. Security considerations

- **The analogue hole** cannot be closed, so the design makes copying
  traceable rather than impossible. The watermark (section 8) has been
  tested with real music against common transformations and against
  attacks that know the scheme, but not by ear, and it does not resist
  collusion of several devices (section 8 and below).
- **The trusted computing base at N2 is the whole Linux kernel**, plus any
  device that can read memory by DMA if the IOMMU does not restrict it.
  `lockdown=confidentiality` keeps user space, root included, out of kernel
  memory, but not a kernel bug that discloses memory, nor a malicious
  Thunderbolt or PCIe device on a machine without a strict IOMMU. The module
  protects against a modified kernel or module (Secure Boot, approvals), not
  against a legitimate kernel with a vulnerability. Code that runs in the
  kernel on attacker-controlled input (the FLAC decoder, the UKI parser for
  self-approval, the PCR 7 event-log replay, responses from the TPM) is the
  most likely place for such a bug. It is fuzzed with libFuzzer, ASan and
  UBSan in continuous integration (`n2/pruebas/fuzz/`); the first runs found
  two out-of-bounds reads in the UKI parser, now fixed. N1 has a much smaller TCB (the TEE).
- **Digital outputs.** See 9, item 5: at N2 a recording made from a USB
  gadget or an HDMI capture device is digital and lossless (with the
  watermark), which makes removal attacks on the watermark easier than from
  an analogue recording.
- **The watermark points at a device but does not prove who leaked.** Its
  key is secret (6.4), so a third party cannot stamp another device's mark,
  but the store can compute any device's mark. Several devices together
  can remove it by averaging their copies (section 8).
- **A compromised authority key** allows booting any image with access to S
  on every N2 device. Authorities SHOULD keep this key in an HSM, as
  distributions do for their Secure Boot keys.
- **Trusted TPM roots** decide which TPMs are accepted at N2. They are a
  policy choice by whoever builds the module. Including a test root in a
  production build would let any emulator pass as a TPM.
- **Authenticated reads.** PCR values and the counter C are read through
  EK-salted sessions (an audit session for `TPM2_PCR_Read`, owner
  authorisation for `TPM2_NV_Read`), so a response altered on the bus fails
  its HMAC check.
- **The foundation key** signs UKIs that devices approve by themselves
  (10.5). Like the authority key, it SHOULD be kept in an HSM.
- **Denial of service** is always possible: deleting the blobs or the
  counter locks the device, which then needs re-provisioning. Recovering
  purchases after that relies on the personal key (section 13).
- Everything has been tested in emulators (QEMU, OVMF, swtpm, OP-TEE),
  except the N2 TPM core, which has also run on a real TPM (an AMD Pluton).

## 13. Ownership: personal key, pairing and transfer (draft)

This section is a design for review. Attestation and pairing (13.2 and
13.3) work in the N2 kernel module and are tested in two VMs, each with its
own TPM (steps 18 to 21 of `n2/demo_vm.sh`), and in the TPM core with two
swtpm devices (`n2/pruebas/prueba_emparejar.sh`). So do the pairing table,
copy serials, released copies, receipts and unpairing (13.4), and lending
and resale (13.5; resale is in steps 22 and 23 of the VM demo, loans in the
core test), the owner's PIN (13.1), and recovery and theft through the
store (13.6, in the reference store and the core test). What remains is
listed in 13.6 and section 14.

A purchase that only plays on one device is not ownership. The owner needs to
play it on all their devices, keep it when a device breaks, and lend or sell
it, all without an account and without internet. The rest of this section
explains how.

### 13.1 The personal key

The **personal key** is a role, not a separate gadget: one of the owner's
Signet devices at level N2 or N1 (the PC, the phone, the car) plays it, with
its secure environment doing all the work. A dedicated chip (for example an
NFC JavaCard) MAY play the same role later, under the same rules.

The device that holds the key keeps, in its secure environment:

- the **owner identity** `T`: an Ed25519 key pair derived from a 32-byte
  recovery seed that is shown to the owner once, as words, at setup
  (13.6). `T` identifies the owner (it signs pairings, transfers and
  revocations). It never decrypts music;
- the **pairing table**: up to `N` paired devices (`N` = 8 in the reference),
  each with its device ID, level and a pairing serial;
- the **transfer counter**: a monotonic counter (a TPM NV counter at N2,
  secure storage with a counter at N1) used against replay (13.5).

At N2 all of this is kept in an NV index whose authValue is S, so only the Signet module in an approved boot can use or change it.
The owner confirms every pairing, transfer and unpairing without a receipt
with a PIN. In the reference module, the state keeps
`HMAC(S, "signet-pin" || PIN)`, so no one can test PINs without S, neither
offline nor against the TPM; only through the module, which counts failures
in the same state and, from the third in a row, makes the owner wait 1, 2,
4… minutes on the TPM clock. It does not use the TPM's dictionary-attack
protection: that lockout is shared by everything that uses the TPM (a
disk-encryption PIN, for example), and root can often reset it with an
empty lockout authorisation.

Purchases are made to the personal key: the store sells the licence to the
key device's device key (section 6), exactly as today.

### 13.2 Device attestation

Before a key gives a device a copy, the device MUST prove that its device key
lives in genuine secure hardware and can only be used by Signet at the level
it claims. Otherwise a program could pose as a device and receive the content
key in the clear.

At N2 the device B proves it with its TPM:

1. **The TPM is genuine:** B sends its EK certificate chain, which the key
   verifies as in 10.3.
2. **K_B lives in that TPM:** the key runs `TPM2_MakeCredential` with B's EK
   and the name of B's signing key K_B, over a fresh secret. Only that TPM can
   recover the secret with `TPM2_ActivateCredential`, and only if K_B is
   loaded in it. B returns the secret.
3. **D_B and K_B were created by Signet:** an authValue cannot be attested,
   so a key with the right attributes but a password known to root would
   look the same. What can be attested is *how a key was created*. The
   module creates D_B and K_B at provisioning with PCR 11 recorded in their
   creation data (`creationPCR`), while PCR 11 is in an approved
   `enter-initrd` state, where only the approved initramfs runs. B's module
   signs `TPM2_CertifyCreation` of D_B and of K_B with K_B, with qualifying
   data `H(nonce || level || device ID || recipient ID)`. The TPM only
   certifies creation data that it produced itself (creation ticket).

**In both directions.** Before a device receives anything (a copy, a sale or
a loan), it checks the sender the same way: the sender answers a challenge
from the receiver, with 16 zero bytes as recipient ID, and the receiver's
module verifies that attestation and that neither device is revoked
(13.6). Only then does the receiver attest, with the sender's device ID as
recipient ID, so its attestation is valid for that sender and no other. The
module only produces such an attestation in the same session as a successful
check of that sender, within a minute, and only once. The sender's module
computes the qualifying data with its own ID, so an attestation made for
another key, or one without a recipient, is refused.

The key's challenge travels through untrusted storage (and the key may
reboot before the answer arrives), so the key authenticates it: it carries
B's EK, the name of K_B and a MAC computed with S. The key only accepts
answers to challenges it issued; otherwise root could write a challenge
whose secret it already knows and fake the proof that K_B is in B's TPM.

The key checks:
- that the challenge is its own;
- the secret;
- that D_B and K_B have the attributes and empty policy of the keys the
  module creates;
- that each certified object is the key presented (its name) and that its
  creation data is the one given (its hash);
- that the creation data records only PCR 11, with a value the key accepts
  (the `enter-initrd` state of an approved UKI);
- both signatures, the level, and that the recipient ID is its own.

A key that root creates after the phase is closed records another PCR 11
and is refused. At N1 the TA's device
key needs an equivalent device certificate from the SoC vendor; that is not
specified yet. N3 devices cannot be attested, and only receive N3 releases.

### 13.3 Pairing

Pairing is local (USB, Bluetooth, NFC or a file), and is confirmed with the
owner's PIN on the key:

1. The key attests to B, and B checks it (13.2, in both directions); then B
   sends its attestation for the key and D_B's public key.
2. The key verifies it and adds B to its table. If the table is full, it
   refuses.
3. The key signs a pairing record with `T`:
   `{owner T, device ID, level, pairing serial, date}`.
4. For each purchase whose minimum level is at most B's level, the key
   re-wraps the content key for D_B **inside its secure environment**. At N2,
   the module unwraps it with D_key in the TPM and encrypts it to D_B with
   `TPM2_RSA_Encrypt` (OAEP, same label: section 6.3), with parameter
   encryption. The content key never leaves the kernel and the two TPMs.
   Each copy carries the purchase ID and a copy serial.

A paired device plays its copies offline, like any licence. A copy cannot
replace the licence inside the `.signet` file, because the label's signature
covers it: it travels as a separate file, and the player uses it instead.

### 13.4 Copies that cannot come back from a backup

A licence is a file, and anyone can keep a backup of it. Releasing a copy
(to unpair a device or to sell the purchase) only means something if the
device refuses that copy afterwards. Each device therefore keeps, in its
secure environment, the list of copy serials it has **released**, and MUST
refuse to open a released copy. At N2 that list lives in an NV index with S
as its authValue: an NV index cannot be rolled back by copying files.

To release a copy, the device's module adds its serial to the list and signs
a **release receipt** with K_B: `{purchase, copy serial, device ID}`. The key
accepts receipts only from devices in its table.

In the reference module, all of this state lives in one NV index
(`0x0181A111`, 1680 bytes) whose authValue is S and whose contents carry an
HMAC with S: root can neither read it (to keep it and restore it later) nor
forge it, and if it deletes it and creates another, the HMAC fails. A copy is
`licence (256) || serial (8) || purchase (16)`, where the purchase ID is the
first 16 bytes of `H(original licence)`, and its OAEP label is
`hex(H(rules || serial)[:16]) || 0x00`, so a copy cannot be opened under
another serial. A receipt is `"SGB1" || purchase || serial || device ID ||
signature`, signed by K over `H("signet-liberacion" || purchase || serial ||
device ID)`.

### 13.5 Lending and resale

Both are local, from one personal key to another, and work like this:

1. The selling key gathers release receipts for **every** copy of the
   purchase it handed out. A copy on a device that is lost or never returns
   blocks the sale of that purchase. This is the price of working offline.
2. It releases its own copy as well, increments its transfer counter, and
   signs a transfer record with `T`:
   `{purchase, from T, to T', counter value, kind, expiry for loans}`.
3. It re-wraps the content key for the buyer's key device, attested as in
   13.2, the same way as for pairing.

The transfer counter makes each transfer record unique and ordered, so a
transfer cannot be replayed or duplicated from a copied state. Loans carry an
expiry: when it passes, the borrower's key stops opening the copy and gives
the purchase back with a release receipt. Mass transfers can be slowed down
with a PIN and a delay between transfers.

In the reference module:

- **A sale** gives the buyer's key a licence of the original kind (its OAEP
  label is the rules' own), so the buyer can pair it, lend it or sell it
  again. The seller adds the purchase to its own released list.
- **A loan** is `licence (256) || serial (8) || purchase (16) || duration
  (8, ms)`, with OAEP label `hex(H(rules || serial || duration)[:16]) ||
  0x00`, so the duration cannot be changed. The borrower cannot copy or
  transfer it. The first time it opens it, it records in its own state when
  it expires, using the TPM clock read through an authenticated session.
- **The TPM clock** counts time the device is on, not calendar days, and can
  go back after a power cut (the TPM only saves it now and then, and then
  reports `safe = NO`). The borrower therefore never lets the loan's time go
  backwards, and each new boot with `safe = NO` uses up one hour of the
  loan. A normal shutdown uses up nothing.
- **Returning a loan:** the borrower releases it (a release receipt). With
  the receipt, the lender removes the purchase from its released list and
  can play it again. A loan can be returned after it has expired.
- **Transfer records** signed with `T` are not implemented yet.

### 13.6 Recovery and theft

- **Losing a paired device** costs nothing: its copies stay unusable
  elsewhere, and the key can unpair it without a receipt. That spends one of
  a limited number of "unpairings without a receipt" (4 in the reference),
  so it cannot be used to get unlimited devices.
- **Losing the key device:** the owner proves `T` with the recovery phrase
  and the store re-sells to the new key device what is still the owner's,
  and publishes a signed revocation of the old key device. This needs
  internet once, and the store has to know who owns each purchase: it
  records the owner and the buying key's K at each sale, and when one key
  sells to another it signs a **transfer record** with its K
  (`"SGT1" || purchase || from ID || to ID || counter || kind || duration ||
  signature`), which the buyer takes to the store. Otherwise the seller
  could sell offline and then recover the same purchase by claiming a lost
  key. (Decided: recovery goes through the store; an offline backup key
  would leave the purchase duplicated if the "lost" key reappears.)
- **Theft:** without the PIN the key cannot pair or transfer. With the
  phrase, the owner asks the store for a dated revocation of the stolen key
  device. A leak with its watermark after that date points at the thief,
  not at the owner.
- **Applying revocations:** the store publishes a versioned list of revoked
  devices, signed with an RSA-2048 key whose public part the module has
  compiled in (as it has the authority's):

  ```
  "SGD1" || version (u32) || n (u32) || n device IDs (8 bytes each, the
  binary form of 6.2, strictly increasing) || signature (256)
  ```

  signed with RSASSA-PKCS1-v1_5 over
  `"signet-revocaciones" || H(version || n || IDs)`. The list travels with
  every purchase (header field `revocaciones`, base64), as on Blu-ray, and
  the rules of the purchase carry its version (5): changing either changes
  the label, so a purchase cannot be stripped of the list it was sold with.
  The module
  - verifies the signature with the TPM and refuses a list older than the
    highest version it has seen, which it records in its ownership state
    (13.4), so the list cannot be rolled back;
  - refuses to open a purchase whose rules ask for a newer list than the one
    loaded;
  - once it has seen any list, refuses ownership operations (attesting,
    copying, transferring) unless a list at least that new is loaded; and
    then refuses them if this device is revoked, or if the other device is.

  So a revoked device stops being able to receive or give anything as soon
  as it sees the list, which happens when it buys anything new; honest keys
  refuse to pair with it or sell to it; and, because the receiver also
  checks the sender (13.2), a device with the list refuses to receive from a
  revoked key even if that key never loaded the list. A receiver that has
  never seen a list as new as the revocation can still be sold to, offline;
  buying anything new from the store brings it the list.

The reference store (`signet/tienda.py`) keeps `T` as an Ed25519 key derived
from a 32-byte seed. The phrase is that seed in Crockford base32, 52
characters plus a check character, in groups of four.

## 14. Not yet specified

- Restricting USB and HDMI audio outputs at N2 to releases that allow
  digital outputs (as Bluetooth is), since the player cannot tell a real
  device from a capturing one (9, item 5).
- Lossy codecs (Opus), and FLAC above 16 bits per sample.
- The formats of the ownership records of section 13, attestation at N1,
  and a dedicated chip as personal key.
- Distribution and revocation of label keys and of device keys.
- **Several stores and the revocation list.** The module has one store's
  public key compiled in to verify the list of revoked devices (13.6). With
  several stores, the options are: one key per store, each with its own list
  and version; a common revocation service that signs a single list; or each
  label signing the list for its releases. It also has to be decided who may
  revoke whom: a store should not be able to revoke the device of someone who
  never bought from it.
- **A store that closes.** What was bought there still plays, and can still
  be paired, lent and resold locally, but it can no longer be recovered if
  the personal key is lost, because only the store knows what belongs to
  whom (13.6). Possible answers: the store deposits its sales records with
  the label or a third party; several stores share them; or the label can
  perform recovery itself.
- Re-sealing O after an SBAT policy change (10.6).
- Letting a TPM without an EK certificate in NV (some firmware TPMs) supply
  its certificate from disk, and shipping known vendor intermediates.
- Listening tests of the watermark with good headphones and several
  listeners (so far, one listener on a Bluetooth speaker: 8.1), and a
  psychoacoustic model to adapt its strength; collusion-secure codes, so that several devices together cannot
  remove the watermark.
- A secure audio path for N1 on real hardware; Bluetooth at N1; and, at N2,
  registering the module's A2DP endpoint with BlueZ (the reference player
  only connects an L2CAP channel itself) and testing with a real headset.

## 15. Test vectors

Rules record for N2, 2 channels, 44100 Hz, 4410 samples per frame, 100
frames, Bluetooth allowed, not transferable:

```
53475231 01 01 02 02 0000ac44 0000113a 00000064 00000000
oaep_label = "e5177c498d33a15655a17362573d0d42" || 0x00
```

The same release in FLAC (flag bit 2 set):

```
53475231 01 01 06 02 0000ac44 0000113a 00000064 00000000
oaep_label = "66824ac4a19fcaf9df290e9a42a0f3d9" || 0x00
```

Watermark chips for `W = 00 01 02 … 1f`: frame 0 is
`H("signet-marca3" || W || 00000000)`, which starts `70057241…`. So tiles 0
to 7 go `−1 +1 +1 +1 −1 −1 −1 −1` (in dB: down, up, up…).

Phase events: `H("enter-initrd")` =
`51e6b92f405d1f98d96e3de343d61d420ad6923b25de21d766f9298192f14fed`.

Message hashes signed by the authority:

- Approval with `pcr11` = 32 zero bytes and version 1:
  `8e89b5d84ce12ae02ea4557056964c1a63eed3df5232791d4c94f799d63d26eb`.
- Revocation `until` = 2:
  `0e0868eda03a525120c7b7c2cacbdd75b11e31d5f231db2ba65d41f64ca65329`.
