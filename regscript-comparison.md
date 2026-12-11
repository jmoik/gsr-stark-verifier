# GSR figures for regscript's Stwo comparison

Jeremy Rubin's [lookback study](https://github.com/JeremyRubin/regscript/blob/bcef909d413d7734f40ff6cd4023e4374b49636b/studies/stark/lookback/README.md#stwo-results) lists the GSR Stwo verifier at 370,387 WU. That is the mined spend, made before GSR's macro compression step. In macro form the same verifier is **269,825 WU**, below the study's whole-leaf LZ4 spend (284,293 WU) and its framed spends (349,173–354,555 WU). Only the Recursive Stwo verifier in `recursive-stwo/` is compared here.

| Verifier | Program bytes | Total WU | Median ms |
| --- | ---: | ---: | ---: |
| **regscript study, Apple M4** | | | |
| Mined GSR | 144,905 | 370,387 | 56.349 |
| Whole-leaf LZ4-HC | 59,008 | 284,293 | 12.396 |
| 16 KiB frames | 123,677 | 354,555 | 19.865 |
| 32 KiB frames | 99,496 | 350,783 | 19.693 |
| 64 KiB frames | 87,274 | 349,173 | 19.714 |
| **Our measurements, Apple M4 Pro** | | | |
| Mined spend, GSR | 144,905 | 370,387 | 31.63 |
| Macro form, GSR | 44,345 | 269,825 | 20.49 |
| Macro form, GSR with recent optimizations | 44,345 | 269,825 | 11.31 |

All rows carry the same 224,896 bytes of proof and hints. The framed rows also carry 5,588 to 36,609 annex bytes.

## Notes

- **Macro form.** The mined spend with only its script replaced: ported to the current `gsr` node and compressed into macros by [`compress.py`](https://github.com/jmoik/gsr-stark-verifier/blob/86fe8799509ecdbd7c33f20e3237449de500ee10/risc0-succinct/tools/compress.py). It has not been mined yet.
- **GSR.** The mined spend runs on the node revision it was mined with (`d279905260`). The macro form runs on the tip of the public `gsr` branch, [`1ef816318a`](https://github.com/bitcoin-gsr/bitcoin/commit/1ef816318a879fa3ef0746ad89460789c658d9e2).
- **Recent optimizations.** Five interpreter commits on top of that tip, not published yet. The varops consumed are identical with and without them (1,327,381,156), and differential runs found no change in results or errors.
- **Time.** Milliseconds in the two blocks are not directly comparable: the same mined spend reads 56.3 and 38.8 ms in two of the study's timing rounds and 31.6 ms here. Depending on whether the times are read directly or scaled by that shared spend, the study's whole-leaf verifier is between level with optimized GSR and 1.8 times faster, and its framed rows are between level and 1.8 times slower. Running both on one machine would settle it.
- **LZ4.** The study's 284,293 WU relies on LZ4 compression of the leaf, which GSR does not have. Uncompressed, that spend is 1,107,596 WU. GSR's figure uses macros only.
- **Same verifier.** The study's verifier is a mechanical lift of ours: its `stwo.py` compiles it from our script, and it consumes the same proof and hints. A read-only review of the study at commit `bcef909` found no omitted check.
- **Method.** Our times are the median of nine batches of sixteen verifications, including the Taproot commitment check and macro unrolling. The study labels its times as a prior timing round.
