# sha256-stream

Hash stdin or a file with SHA-256 while reading in bounded chunks. The implementation uses only the Rust standard library and keeps memory usage tied to the selected chunk size rather than the input size.

## Quick start

```console
$ printf 'dns-records\n' | cargo run --quiet -- --chunk 4
9f...
```

For a file:

```console
$ cargo run --quiet -- dns-records.txt --chunk 65536
8d...
```

## How it works

`src/sha256.rs` maintains the SHA-256 state and a 64-byte block buffer. `update` accepts arbitrary slices and compresses complete blocks as they arrive. `finalize` applies padding and writes the digest as 32 bytes. The CLI reads from stdin or a file in `--chunk` sized reads, feeding each read directly into the hasher.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `FILE` | stdin | Input file. Use `-` to read stdin explicitly. |
| `--chunk BYTES` | `65536` | Read size for each hashing update. Must be between 1 and 8388608. |
| `-h`, `--help` | | Print usage and exit. |

Exit codes: `0` for a successful digest, `2` for invalid arguments or I/O errors.

## Examples

Hash a large file with a small read buffer:

```console
$ cargo run --quiet -- archive.tar --chunk 4096
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

The digest is lowercase hexadecimal and does not include the file name.

## Project layout

- `src/main.rs` — argument parsing, input selection, and output formatting.
- `src/sha256.rs` — streaming SHA-256 state machine and inline unit tests.
- `Cargo.toml` — package metadata with an empty dependency list.

## Development and tests

```console
$ cargo test
$ cargo check --all-targets
```

The unit tests cover the empty input vector, the `abc` vector, and a chunked update sequence that must match a single update.

## Limitations

This is a correctness-focused implementation for command-line hashing. It does not offer keyed hashing, hardware acceleration, or parallel file processing. The license is MIT; see `LICENSE`.
