# `img4lift`

`libimg4lift` rehosts the original x86-64 AppleImage4 and corecrypto KDK code as a userspace static library. `img4verify` is a command-line client to run IMG4 blobs through the lifted routines. `img4trace` is a Frida Gum instrumentation client for the same library (w/ Stalker execution coverage).

## Why?

This started while I was removing JAMF management from M1 Macs at the behest of my former organization's IT department as part of a pentesting job. Going down a side path on that problem led me to realize that the code for parsing IMG4 binaries (along with the certificate and trust-chain logic required for secure boot) is not isolated to one component but instead shared across a huge portion of Apple's software and firmware stack. While the reason that Apple went with ASN.1 instead of their PList format is [technically unknown](https://theapplewiki.com/wiki/IMG4_File_Format), I believe it's because they already had tested, firmware capable code that implemented DER and much of the associated crypto logic.

This was actually proven a while after the JAMF removal project had ended, (see [amarioguy's breakdown of iBoot's Image4 validator](https://amarioguy.github.io/2025/10/20/iboot_image4_validator.html)), and we now know that everything from iBoot and SecureROM/SEPROM up to the AppleImage4 kext wraps the same core `libImg4Decode` library, backed by `libDER` for in-place ASN.1 decoding and corecrypto for hashing and PKI verification. The problem is that you can't rely on Apple's open-source drops to study or test what's actually shipping since AppleImage4 and libImg4Decode are closed-source, `libDER` stopped being disclosed on apple-oss-distributions altogether, and corecrypto rarely gets updated there (and lately, Apple's GitHub releases seem to have stalled out completely). Plus, none of the PQC stuff is open source (I haven't found any instances of IMG4 files in any of the new IPSWs I've checked actually using this type of cryptography, but in theory Apple should start using it in the next couple of years).

What Apple does still ship (with symbols intact!) is the AppleImage4 and corecrypto binaries inside macOS Kernel Debug Kits (KDKs). Concordantly, trying to stress-test, trace, or fuzz the real Image4 parser inside iBoot, an emulator, or a live XNU kernel is painful, and traditional iBoot patches (like stubbing out the property validation callback) bypass too much of the state machine to properly exercise edge cases. Rehosting the KDK code into a userspace static library (`libimg4lift`) side-steps all of that since running Apple's actual, current parser and crypto routines directly means no stale apple-oss-distributions snapshots, no clean-room guesswork, and no kernel debugging.

I haven't actually done anything with this capability (building a fuzzer for this sort of thing is a project in-and-of-itself) since I've more or less lost interest in the project, but there is a normal userspace target you can feed IMG4 blobs to (img4verify) and instrument with Frida Stalker (`img4trace`). There's a tiny bit of AFL++ support in `img4trace`.

## Building

The `libimg4lift` and associated tools may be built on aarch64 macOS with GNU Make. This software will not build on non-macOS and non-aarch64 systems due to the lifted code expecting XNU/Darwin ABI symbols, missing headers, and the hardcoding of Rosetta assumptions (the lifted code is x86-64). There harness also requires the Mach-part of XNU for checking the validity of foreign ABI pointers to discern between harness issues and lifted-code issues.

You should also grab the KDK specified in `PIN` from Apple's website, install the `.pkg`, and move/copy the directory to `kdk` here or pass `--kdk`.

```
make
```
