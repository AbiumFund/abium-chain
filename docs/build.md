# Builds you can repeat

You should not have to trust a binary from us. Build it yourself and compare.

## Get the same binary

The result depends on the compiler, the target and the paths. Our releases are built in the official Rust image, in the directory `/build`:

```sh
git clone https://github.com/AbiumFund/abium-chain && cd abium-chain
git checkout v0.7.0
docker run --rm -v "$PWD":/build -w /build rust:1.92.0-bookworm cargo build --release --locked
sha256sum target/release/abium
```

The programs for macOS and Windows in a release are built by GitHub on its own machines, without Docker. We do not promise that you get the same bytes there.

Compare the hash with `SHA256SUMS` of the [release](https://github.com/AbiumFund/abium-chain/releases). `Cargo.lock` fixes the version and the checksum of every dependency.

## Check where a release comes from

Releases are built by [GitHub Actions](../.github/workflows/release.yml) from a tag, not on our computers. Every file carries a signed statement about the commit and the workflow that produced it:

```sh
gh attestation verify abium-x86_64-linux.tar.gz --repo AbiumFund/abium-chain
```

If a hash differs although you followed the steps, please [tell us](../SECURITY.md).
