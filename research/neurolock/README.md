# Trust gated updates and lockouts in continuous keystroke authentication

The desktop demonstration uses synthetic inputs. This separate offline study used recorded timing data from the [Carnegie Mellon University Keystroke Dynamics Benchmark](https://www.cs.cmu.edu/~keystroke/) by Killourhy and Maxion. The experiment evaluated recognition and replayed a numerical lockout policy. No live device was locked.

[Prototype for context](https://github.com/waltr0/bioMetric/tree/2a98db6694a680caf0a63f4949f48b74e1e77ae3) · [CMU benchmark documentation](https://www.cs.cmu.edu/~keystroke/)

## Reading the table

The experiment used 20,400 repetitions from 51 typists. Sessions 1–2 provided enrolment samples, 3–4 supplied updates and 5–8 supplied tests. The study used extracted numerical routines in Supplement S1. The linked application is a separate implementation context.

**folds.csv** contains means from the nine fold files in Supplement S1 for three comparisons. Each row averages 17 targets for one method, fold and seed. There are three folds and three training seeds per method. The same 51 typists appear across seeds. No participant-level records or raw samples are included.

- All rates are percentages. Average the nine equally sized rows for each method.
- **eer** is the equal error rate. The frozen model averaged 7.16%, refreshing the reference alone gave 6.25%, and gated updates gave 6.08%.
- **frr** is the genuine rejection rate at the configured threshold. The gated model rejected 28.45% of genuine blocks.
- **defaultN_owner** is the percentage of genuine sessions triggering a lock within ten scores when the replay delivers a score every N seconds. Use the gated rows for this comparison. At eight seconds every genuine session triggered a lock.

The replay imposes the score timing. Real usage patterns could differ. The aggregate table supports point estimates. Reconstructing uncertainty intervals or repeating training requires the original study materials.

## Check the reported results

From this folder, use Python 3.10 or newer. The script reads the included CSV files with the standard library and requires no network access.

    python verify_counts.py

Expected output

    51 typists | 7.16% frozen | 6.25% refresh | 6.08% gated | 100% lockouts at 8 s

The check verifies the table digests and recomputes the selected counts or means. It does not rerun the original experiment.
