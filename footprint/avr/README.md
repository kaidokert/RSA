# AVR footprint campaign

Install the shared host tool, replacing `VERSION` with the version
[`avr.yml`](../../.github/workflows/avr.yml) installs, then run either the
full or CI-sized campaign:

```sh
cargo install krabi-caliper --version VERSION --locked --features cli,campaign
cargo krabi-caliper run rsa-avr
cargo krabi-caliper run rsa-avr-fast
```

For local toolkit development, install with
`cargo install --path ../../../krabi-caliper --features cli --force`.
The campaign builds with the nightly pinned in `rust-toolchain.toml` and
retains ELF, protocol, stack, timing, and baseline-delta reports below
`target/krabi-caliper/`.
