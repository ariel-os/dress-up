# SUIT minimal `no_std` example

This example does the same as the [minimal example](../minimal), but runs
in a `no_std` environment on bare metal: a Cortex-M3 (TI LM3S6965), emulated
by QEMU. There is no operating system, no filesystem and no allocator.

## Differences to the `minimal` example

- The manifest (`../minimal/suit.cbor`), the payload (`../minimal/payload.bin`)
  and the public key (`../minimal/public.pem`) are embedded into the firmware
  at build time with `include_bytes!`, instead of being read from files.
- The ES384 signature is verified with the pure Rust [`p384`] crate instead of
  `cose-rust` and OpenSSL, which require `std` and a C library. The COSE_Sign1
  structure is parsed with `minicbor`, and the PEM public key is decoded into a
  stack buffer with `pem-rfc7468`, so no allocator is needed.
- The component storage is a `heapless::Vec` instead of a `Vec`.
- Output goes through semihosting.

## Requirements

- Nightly or stable Rust with the `thumbv7m-none-eabi` target:

  ```console
  rustup target add thumbv7m-none-eabi
  ```

- `qemu-system-arm`

## Usage

Build and run the example in QEMU with:

```console
cargo run --release
```

The expected output is:

```text
minimal suit manifest example (no_std)
Verified manifest signature
Storage now contains: [68, 65, 6c, 6c, 6f, 20, 77, 6f, 72, 6c, 64, 21, 0a]
```

QEMU exits with the status of the application. Press `Ctrl-A X` to quit it
manually if it does not exit.

To only build it, without the target installed, use nightly with `build-std`:

```console
cargo +nightly build --release -Zbuild-std=core
```

## Public key

The public key is the PEM-encoded P-384 key `../minimal/public.pem`, shared
with the `minimal` example. It must match the key used to sign
`../minimal/suit.cbor`, so regenerating one requires updating the other.

[`p384`]: https://crates.io/crates/p384
