# GSR figures for regscript's Stwo comparison

Jeremy Rubin's [lookback study](https://github.com/JeremyRubin/regscript/blob/bcef909d413d7734f40ff6cd4023e4374b49636b/studies/stark/lookback/README.md#stwo-results) lists the GSR Stwo verifier at 370,387 WU and 56.3 ms. That is the mined spend, made before GSR's macro compression step and before recent interpreter work. The table reruns the study's benchmark, unmodified, on one machine and adds the current GSR. Only the Recursive Stwo verifier in `recursive-stwo/` is compared here.

| Verifier | Program bytes | Total WU | Median ms | Study's published ms |
| --- | ---: | ---: | ---: | ---: |
| RegScript, whole-leaf LZ4-HC | 59,008 | 284,293 | 8.3 | 12.396 |
| RegScript, 16 KiB frames | 123,677 | 354,555 | 12.5 | 19.865 |
| RegScript, 32 KiB frames | 99,496 | 350,783 | 12.4 | 19.693 |
| RegScript, 64 KiB frames | 87,274 | 349,173 | 12.4 | 19.714 |
| GSR, mined spend | 144,905 | 370,387 | 31.2 | 56.349 |
| GSR, macro form | 44,345 | 269,825 | 20.5 | |
| GSR, macro form with recent optimizations | 44,345 | 269,825 | 11.3 | |

- **Weight.** GSR's macro form is the lightest: 5% below whole-leaf RegScript and 23 to 24% below the framed spends.
- **Time.** Whole-leaf RegScript is about 1.4 times faster than GSR with the recent optimizations. That GSR is about 10% faster than the framed RegScript spends. Without the optimizations, GSR's macro form is slower than every RegScript row.

All rows carry the same 224,896 bytes of proof and hints. The framed rows also carry 5,588 to 36,609 annex bytes.

## Notes

- **How it was measured.** Everything ran on one Apple M4 Pro. The RegScript rows and the mined GSR spend come from the study's own `native_bench.py --lookback` at commit `bcef909`: nine batches of sixteen verifications, mean of two runs that agree within 1.3%. The two macro-form rows come from our harness with the same batch scheme. On the mined spend it reads 31.6 ms, against 31.2 ms in the study's benchmark.
- **Published column.** The study's published times are 1.5 to 1.8 times higher than this rerun in every row. The ratios between its rows hold. In the benchmark's default mode the whole-leaf verifier reads 7.6 ms, which makes it 1.5 times faster than optimized GSR.
- **Macro form.** The mined spend with only its script replaced: ported to the current `gsr` node and compressed into macros by [`compress.py`](https://github.com/jmoik/gsr-stark-verifier/blob/86fe8799509ecdbd7c33f20e3237449de500ee10/risc0-succinct/tools/compress.py). It has not been mined yet.
- **GSR node.** The mined spend runs on the revision it was mined with (`d279905260`). The macro form runs on the tip of the public `gsr` branch, [`1ef816318a`](https://github.com/bitcoin-gsr/bitcoin/commit/1ef816318a879fa3ef0746ad89460789c658d9e2).
- **Recent optimizations.** Five interpreter commits on top of that tip, not published yet. The varops consumed are identical with and without them (1,327,381,156), and differential runs found no change in results or errors.
- **LZ4.** The study's 284,293 WU relies on LZ4 compression of the leaf, which GSR does not have. Uncompressed, that spend is 1,107,596 WU. GSR's figure uses macros only.
- **Same verifier.** The study's verifier is a mechanical lift of ours: its `stwo.py` compiles it from our script, and it consumes the same proof and hints. A read-only review of the study at commit `bcef909` found no omitted check.
- **Builds.** Bitcoin Core's libraries carry its hardening flags; the RegScript library is built with plain `cc -O2`.
