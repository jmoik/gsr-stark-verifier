# GSR figures for the Stwo comparison in regscript's lookback study

Jeremy Rubin's [lookback study](https://github.com/JeremyRubin/regscript/blob/bcef909d413d7734f40ff6cd4023e4374b49636b/studies/stark/lookback/README.md#stwo-results) (section "Stwo results", read at commit `bcef909`) lists the GSR Stwo verifier at 370,387 WU. That is the mined spend, made before GSR's macro compression step. In macro form the same verifier is **269,825 WU**, against the study's whole-leaf LZ4-HC spend at 284,293 WU and its framed spends at 349,173–354,555 WU.

This note covers only the Recursive Stwo verifier in `recursive-stwo/`, the one the study lifted. The RISC Zero verifier in `risc0-succinct/` is a different proof system with its own parameters and is not part of this comparison.

On time, the two sets of measurements come from different setups, so the comparison is a bracket, explained under "Time". The study's whole-leaf prototype is between level with optimized GSR and 1.9 times faster. Its framed rows are between about level with optimized GSR and 1.6 to 1.8 times slower.

| Verifier | Program bytes | Annex bytes | Total WU | Median ms |
| --- | ---: | ---: | ---: | ---: |
| **Measured by the regscript study, Apple M4, prior timing round** | | | | |
| Mined GSR | 144,905 | 0 | 370,387 | 56.349 |
| Whole-leaf LZ4-HC | 59,008 | 0 | 284,293 | 12.396 |
| 16 KiB frames | 123,677 | 5,588 | 354,555 | 19.865 |
| 32 KiB frames | 99,496 | 25,997 | 350,783 | 19.693 |
| 64 KiB frames | 87,274 | 36,609 | 349,173 | 19.714 |
| **Measured by us, Apple M4 Pro** (range of batch means in brackets) | | | | |
| Mined GSR spend, `gsr-full` node `d279905260` | 144,905 | 0 | 370,387 | 31.63 (31.14–32.78) |
| Port of the same verifier, `gsr` node `1ef816318a` | 139,129 | 0 | 364,611 | 20.53 (20.14–20.60) |
| Port, `gsr` node `8d5890cc87` (optimized) | 139,129 | 0 | 364,611 | 12.11 (11.88–12.26) |
| Macro form, `gsr` node `1ef816318a` | 44,345 | 0 | 269,825 | 20.49 (20.13–20.71) |
| Macro form, `gsr` node `8d5890cc87` (optimized) | 44,345 | 0 | 269,825 | 11.31 (11.20–11.47) |

The milliseconds in the two blocks must not be compared directly without the assumptions stated under "Time". The weights can be.

## Weight

- The mined spend ([`recursive-stwo/reports/spend.hex`](recursive-stwo/reports/spend.hex)) predates the compress step, [`compress.py`](https://github.com/jmoik/gsr-stark-verifier/blob/86fe8799509ecdbd7c33f20e3237449de500ee10/risc0-succinct/tools/compress.py), which extracts repeated sequences into macros. It uses `OP_DEFINE`/`OP_INVOKE` and runs only on the `gsr-full` node; on the `gsr` node the same verifier is a port of 139,129 bytes.
- The 269,825 WU spend is the real spend with only the script witness item replaced and the control block's parity bit recomputed. It has not been mined. The other witness items are the same 224,896 bytes of proof and hints in all our rows.
- The study's 284,293 WU depends on LZ4 compression of the leaf, which GSR does not have. Uncompressed, its program is 882,309 bytes and the spend 1,107,596 WU. Its README says "The compressed leaf and allowance are local prototype rules." GSR's 269,825 WU uses macros only.
- Outside program and payload, our spend has about 586 WU of transaction overhead (33-byte control block) and the study's P2MR spend about 389 WU.

## Time

- **Absolute times differ between rounds.** The same mined GSR spend reads 56.349 ms in the lookback table, 38.779 and 39.059 ms in the study's [parent README](https://github.com/JeremyRubin/regscript/blob/bcef909d413d7734f40ff6cd4023e4374b49636b/studies/stark/README.md#native-timing-against-gsr), and 31.63 ms on our machine. The whole-leaf verifier reads 12.396 ms in one round and 7.838 and 7.960 ms in the other.
- **Ratios within a round.** In the lookback round the mined GSR spend takes 4.5 times as long as whole-leaf and 2.8 to 2.9 times as long as the framed rows; in the other round, 4.9 times as long as whole-leaf. On our machine the optimized interpreter runs the port 2.6 times faster than the mined spend and the macro form 2.8 times faster.
- **Estimate, as a bracket.**
  - *Reading the milliseconds directly*, on the assumption that the hardware is about equal: the study's whole-leaf verifier takes 7.8–12.4 ms across its rounds against 11.3–12.1 ms for optimized GSR, so it is between level and about 1.5 times faster. Its framed rows, at 19.7–19.9 ms, are 1.6 to 1.8 times slower than optimized GSR.
  - *Scaling by the shared mined spend:* whole-leaf is 1.6 to 1.9 times faster than optimized GSR, and the framed rows are about level. This mixes the study's build of the GSR node with ours.
  - The truth lies in that range. Running both verifiers on one machine would settle it.
- **Interpreter.** [`1ef816318a`](https://github.com/bitcoin-gsr/bitcoin/commit/1ef816318a879fa3ef0746ad89460789c658d9e2) is the public tip of the `gsr` branch of bitcoin-gsr/bitcoin. The optimized rows add five commits that exist only locally so far:
  - `85c84c41a4` reusable_macros: copy repeated macro expansions while unrolling
  - `79cd4e7038` interpreter: decode single-byte Tapleaf 0xC2 instructions inline
  - `5f988a540c` interpreter: read Tapleaf 0xC2 zero tests and indexes without BigUint
  - `44ab305354` interpreter: compute small Tapleaf 0xC2 numbers as 64-bit integers
  - `8d5890cc87` script: reuse the storage of removed small Tapleaf 0xC2 stack values

  They are meant to change no consensus behaviour. The varops consumed are identical before and after (1,306,473,856 for the port, 1,327,381,156 for the macro form), and fuzz and evalscript differential runs found no change in results or errors.
- **Method.** Apple M4 Pro, Apple clang 17.0.0, Release `-O2`, ARM SHA extensions. Nine batches of sixteen timed verifications after two warm-ups, each batch in a fresh process, the forms interleaved; the table gives the median and range of the batch means. The timed region is budget derivation, the Taproot commitment check, macro unrolling, execution and the final check. There is no signature hash, because the script has no signature check.

## Are the two verifiers the same?

These are findings of a read-only review of the study at commit `bcef909`. Nothing was run.

- The RegScript verifier is a mechanical lift of our port, not a separate implementation: `studies/stark/stwo.py` compiles it from the 139,129-byte script in `recursive-stwo/profiles/bws-v1.json` at upstream commit `a10f734`.
- It consumes the identical 224,896 bytes of proof and hints, extracted from our `reports/spend.hex`. `replay.py` pins the hashes of the profile and of that proof stream.
- Statement and checks are the same: M31/QM31 arithmetic, SHA-256 Merkle trees, 28 grinding bits, blowup 2^9, 8 queries and the same 10,820 hints. The review found no omitted check.
- The study's tests assert acceptance and 13 rejections; ours run 397 negative cases.

## Caveats

- Our machine is an M4 Pro; the study says Apple M4. Both have the same core design, so hardware probably explains little of the spread on the mined spend (56.3, 38.8 and 31.6 ms). Timing round and the build of the GSR node are the more likely causes: the study's 38.8 ms and our 31.6 ms use the same node revision, `d279905260`.
- The study labels its lookback time column as a prior timing round.
- The study's framed rows include annex padding that pays for work under its budget.
- The two work budgets (the study's credit of 656 + 4W units, and BIP 440 varops) are not comparable, so no work figures are compared here.
