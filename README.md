# VM Vulnerability Prioritization

`vm_prioritization` is a Rust CLI and WebAssembly-compatible library that
deduplicates vulnerability findings, correlates them by asset, calculates a
0-100 risk score, and assigns a remediation priority.

The executable reads JSON findings, writes the prioritized result as
pretty-printed JSON to a file, and prints compact JSON to standard output.

## Build and run

The Rust toolchain is pinned in [`rust-toolchain.toml`](../rust-toolchain.toml).

```bash
cd vm_prioritization
cargo build
cargo run
```

With no arguments, the program uses:

- Input: `findings.json`
- Output: `prioritized.json`

To generate a JSON array of random findings, choose its length and optionally
provide the output path:

```bash
cargo run -- --generate-random 100
cargo run -- --generate-random 25 sample-findings.json
```

Without an output path, generated data is saved as pretty-printed JSON to
`random_findings.json`. The compact generated array is also printed to standard
output. Its fields use the same structure as normal findings, and values are
randomly generated for demonstration and testing (not for security-sensitive use).

Paths can be supplied as positional arguments:

```bash
cargo run -- <input.json> <output.json>
```

For example:

```bash
cargo run -- findings.json prioritized.json
```

The output file contains indented, pretty-printed JSON; standard output
continues to contain compact JSON.

## Input format

The input is a JSON array of findings:

```json
[
  {
    "cve": "CVE-2024-0001",
    "asset": "api-gateway-01",
    "cvss": 8.2,
    "epss": 0.42,
    "kev": true,
    "exposure": "internet",
    "criticality": 5,
    "has_fix": true
  }
]
```

| Field | Type | Required | Default | Meaning |
|---|---|---:|---:|---|
| `cve` | string | Yes | None | Vulnerability identifier, such as a CVE. |
| `asset` | string | Yes | None | Asset or host on which the finding was observed. |
| `cvss` | number | Yes | None | CVSS base score. |
| `epss` | number | No | `0.0` | Exploit probability, normally in the range `0.0` to `1.0`. |
| `kev` | boolean | No | `false` | Whether the vulnerability is in the Known Exploited Vulnerabilities catalog. |
| `exposure` | string | No | `""` | `"internet"` for internet exposure; any other value is treated as not internet-exposed. |
| `criticality` | integer | No | `3` | Asset criticality on a 1-5 scale. |
| `has_fix` | boolean | No | `false` | Whether a fix or remediation is available. |

Malformed JSON or JSON that does not match the `Finding` structure is returned
as an invalid-data error. The CLI currently prints no custom error message:
`main` returns the error to the Rust runtime.

## Processing pipeline

The core logic is implemented in [`src/prioritization.rs`](src/prioritization.rs)
and exposed as `triage(input: &str) -> Result<String, JsError>`. The executable
calls this function, while the `#[wasm_bindgen]` export also makes it usable
from WebAssembly and JavaScript.

### 1. Normalize and deduplicate

The deduplication key is `(cve, asset)` with normalized values:

- CVE: converted to uppercase.
- Asset: converted to lowercase.

For example, `CVE-2024-0001` and `cve-2024-0001` are the same CVE, and
`API-Gateway-01` and `api-gateway-01` are the same asset.

Each duplicate count for a key begins at `0`. The retained record is the record
with the highest CVSS score. If scores are equal, the first record remains
unchanged. Each additional record increments `duplicates`, including records
that are not selected by the highest-CVSS rule.

The selected record supplies the CVSS, EPSS, KEV, exposure, criticality, and fix
fields used for scoring and output.

### 2. Correlate affected assets

After deduplicating, the algorithm creates sets of distinct normalized asset
names for each normalized CVE. The resulting `assets_affected` value is the
number of distinct assets for that CVE.

This information is also used to add the `"Diffusa su N asset"` reason when a
CVE affects at least five distinct assets.

### 3. Calculate the score

The raw score starts with:

```text
CVSS score contribution = clamped CVSS / 10 * 40
EPSS score contribution = clamped EPSS * 25
```

Both values are clamped only for scoring:

- CVSS is clamped to `0.0..=10.0`.
- EPSS is clamped to `0.0..=1.0`.
- Criticality is clamped to `1..=5`.

The following bonuses are then added:

| Condition | Added score | Reason added |
|---|---:|---|
| `kev == true` | `20` | `Sfruttata attivamente (KEV)` |
| `exposure == "internet"` | `10` | `Asset esposto su internet` |
| Criticality | `(criticality - 1) / 4 * 5` | Only at level 4 or 5: `Asset critico (N/5)` |
| CVSS at least `9.0` | None | `CVSS 9.0`-style reason |
| EPSS at least `0.5` | None | `EPSS alto (N%)` |
| Five or more affected assets | None | `Diffusa su N asset` |
| `has_fix == true` | None | `Fix disponibile` |

CVSS and EPSS reasons are informational; they do not add points beyond their
normal score contributions. The final score is capped at `100`.

The returned score is rounded to one decimal place:

```rust
(score * 10.0).round() / 10.0
```

Although `cvss` and `epss` are used clamped for the score, the output currently
contains the selected record's original values.

### 4. Assign priority

Priority is evaluated in this order:

| Priority | Rule |
|---|---|
| `P0` | Score is at least `70`, or the finding is KEV-listed and internet-exposed |
| `P1` | Score is at least `55` (and the P0 rule did not match) |
| `P2` | Score is at least `35` (and the P1 rule did not match) |
| `P3` | All remaining findings |

The KEV-plus-internet rule is an exception: it can assign `P0` even when the
score is below `70`.

### 5. Sort the output

The final array is sorted in this order:

1. Priority, ascending: `P0`, `P1`, `P2`, `P3`.
2. Score, descending.
3. Distinct affected asset count, descending.
4. CVE, ascending, as the final deterministic tie-breaker.

Asset does not participate in sorting after the three preceding fields and CVE.
When every sort key is tied, JavaScript values use stable ordering behavior from
the Rust sort implementation; however, the input-independent tie-breaker CVE
normally resolves records with different CVEs.

## Output format

Each output item contains:

```json
{
  "cve": "CVE-2024-0001",
  "asset": "api-gateway-01",
  "cvss": 8.2,
  "epss": 0.42,
  "kev": true,
  "score": 91.4,
  "priority": "P0",
  "reasons": [
    "Sfruttata attivamente (KEV)",
    "Asset esposto su internet",
    "Asset critico (5/5)",
    "CVSS 9.2"
  ],
  "assets_affected": 3,
  "duplicates": 1
}
```

| Field | Meaning |
|---|---|
| `cve` | Normalized uppercase CVE. |
| `asset` | Normalized lowercase asset name. |
| `cvss` | CVSS of the highest-CVSS selected duplicate record. |
| `epss` | EPSS of the selected record. |
| `kev` | KEV status of the selected record. |
| `score` | Final capped and one-decimal-rounded score. |
| `priority` | `P0`, `P1`, `P2`, or `P3`. |
| `reasons` | Human-readable Italian strings explaining notable factors. |
| `assets_affected` | Number of distinct assets affected by this CVE. |
| `duplicates` | Number of additional records sharing the normalized `(cve, asset)` key. |

`"CVSS 8.2"` is only illustrative: the CVSS reason is emitted only for CVSS
values at least `9.0`.

## Example

The repository includes [`findings.json`](findings.json). Run:

```bash
cargo run -- findings.json prioritized.json
```

The generated [`prioritized.json`](prioritized.json) contains the sorted output.

## Dependencies

- `serde` / `serde_json` provide JSON deserialization and serialization.
- `wasm-bindgen` exposes `triage` to WebAssembly and JavaScript runtimes.
