# Creed Guardian Models (`guardian-models`)

Official release-manifest repository for **Creed Guardian** local safety model artifacts.

Model weights (`*.gguf`) are distributed exclusively via verified **GitHub Releases** on this repository and are never committed to Git history. Clients check [`version.json`](version.json) to discover whether a verified model artifact is currently published.

## Manifest Contract (`version.json`)

`version.json` conforms to [`schemas/version.schema.json`](schemas/version.schema.json) and must match exactly one of two discriminated states:

### 1. No Verified Release Published (`"available": false`)

```json
{
  "available": false,
  "reason": "No verified Guardian model release is currently published."
}
```

When `"available"` is `false`, release fields (`downloadUrl`, `checksum`, `version`, etc.) must not be present.

### 2. Verified Release Published (`"available": true`)

```json
{
  "available": true,
  "version": "2.1.0",
  "modelName": "creed-safety-v2.1",
  "releaseNotes": "Summary of release changes and evaluation notes.",
  "sizeMb": 4200,
  "downloadUrl": "https://github.com/Creed-Space/guardian-models/releases/download/v2.1.0/creed-safety-v2.1.gguf",
  "checksum": "sha256:<64-lowercase-hex-digest>"
}
```

### Enforced Supply-Chain & Security Invariants

[`scripts/validate_manifest.py`](scripts/validate_manifest.py) enforces the following checks in CI on every push and pull request:

- **Strict JSON integrity**: Rejects UTF-8 BOMs, duplicate JSON keys (RFC 8259 parser-differential mitigation), and control or bidirectional-override characters.
- **Cryptographic checksum verification**: Requires `sha256:<64 lowercase hex>` and rejects placeholders (such as `sha256:placeholder`, repeated-character digests, or the empty-file SHA-256 digest).
- **Origin & tag pinning**: Requires `downloadUrl` to use `https://github.com/Creed-Space/guardian-models/releases/download/v{version}/{artifact}.gguf` with no credentials, custom ports, query parameters, fragments, or `..` traversal segments.
- **Live release reachability (`--verify-remote`)**: Confirms the GitHub Release asset responds `200`/`206` over HTTPS while allowing redirects only to GitHub's official release asset hosts.
- **Repository binary guard (`--check-repo .`)**: Rejects any Git-tracked model binaries (`*.gguf`, `*.safetensors`, `*.bin`, `*.pt`, `*.pth`, `*.onnx`), `.env` files, OS metadata, or files `>= 100 MiB`.

## Local Verification

```bash
# Run unit & security regression tests
python3 -m unittest discover -s tests -v

# Validate version.json and repository hygiene
python3 scripts/validate_manifest.py version.json --verify-remote --check-repo .
```
