## Draft: new table in Section 6.11.2 (Testbed C)

### (a) Complete framework (hybrid, mode full), K = 1 first in every pair

| switches | pairs | legitimate host restricted K1 → K3 (K3 Wilson CI) | paired difference [95 % CI] | blocked as a whole K1 → K3 | all legitimate hosts restored K1 → K3 | contained K1 → K3 | attacker detection K1 → K3, ms, mean ± SD (n) | recovery K1 → K3, s, mean ± SD (n) |
|---|---|---|---|---|---|---|---|---|
| 8 | 34 | 1/34 → 0/34 ([0.0, 10.2] %) | -0.029 [-0.149, +0.075] | 0/34 → 0/34 | 33/34 → 34/34 | 34/34 → 34/34 | 747 ± 434 (32) → 915 ± 323 (34) | 1.61 ± 0.76 (33) → 1.72 ± 0.58 (34) |
| 50 | 22 | 10/22 → 0/22 ([0.0, 14.9] %) | -0.455 [-0.653, -0.217] | 3/22 → 0/22 | 13/22 → 22/22 | 22/22 → 22/22 | 814 ± 401 (21) → 897 ± 322 (22) | 2.63 ± 2.06 (22) → 1.73 ± 0.71 (22) |
| 75 | 22 | 13/22 → 0/22 ([0.0, 14.9] %) | -0.591 [-0.767, -0.339] | 6/22 → 0/22 | 15/22 → 22/22 | 22/22 → 22/22 | 727 ± 434 (22) → 906 ± 374 (22) | 2.84 ± 1.92 (22) → 1.92 ± 0.84 (22) |
| 100 | 22 | 8/22 → 0/22 ([0.0, 14.9] %) | -0.364 [-0.570, -0.141] | 6/22 → 0/22 | 21/22 → 22/22 | 22/22 → 22/22 | 553 ± 352 (22) → 876 ± 417 (22) | 3.31 ± 2.74 (22) → 1.72 ± 0.73 (22) |
| all | 100 | 32/100 → 0/100 ([0.0, 3.7] %) | -0.320 [-0.417, -0.229] | 15/100 → 0/100 | 82/100 → 100/100 | 100/100 → 100/100 | 713 ± 414 (97) → 900 ± 351 (100) | 2.49 ± 1.99 (99) → 1.77 ± 0.70 (100) |

### (b) Classifier-only verified mode (ml_only_verified), order counterbalanced

| switches | pairs | legitimate host restricted K1 → K3 (K3 Wilson CI) | paired difference [95 % CI] | blocked as a whole K1 → K3 | all legitimate hosts restored K1 → K3 | contained K1 → K3 | classifier detection K1 → K3, ms, mean ± SD (n) | recovery K1 → K3, s, mean ± SD (n) |
|---|---|---|---|---|---|---|---|---|
| 8 | 35 | 2/35 → 0/35 ([0.0, 9.9] %) | -0.057 [-0.186, +0.050] | 1/35 → 0/35 | 34/35 → 35/35 | 35/35 → 33/35 | 783 ± 560 (30) → 4559 ± 2170 (30) | 2.22 ± 1.11 (34) → 5.38 ± 3.65 (33) |
| 100 | 14 | 7/14 → 0/14 ([0.0, 21.5] %) | -0.500 [-0.732, -0.183] | 5/14 → 0/14 | 11/14 → 14/14 | 14/14 → 14/14 | 745 ± 284 (12) → 4165 ± 1989 (12) | 4.02 ± 2.33 (14) → 5.80 ± 4.04 (14) |
| all | 49 | 9/49 → 0/49 ([0.0, 7.3] %) | -0.184 [-0.314, -0.073] | 6/49 → 0/49 | 45/49 → 49/49 | 49/49 → 47/49 | 772 ± 494 (42) → 4447 ± 2104 (42) | 2.74 ± 1.75 (48) → 5.51 ± 3.73 (47) |

Classifier-only, policy violations detected by the drift check K1 → K3: 6/49 → 7/49; policy violation not detected (no attacker or drift incident): 1/49 → 0/49.

## Draft: new table in Section 6.11.3 (Testbed C, 50 switches, wrong block injected on c1, 10 paired runs per row)

| controllers | restored, independent → shared | paired difference [95 % CI] | target client restored | all legitimate hosts restored | escalated | recovery with sharing, s, mean ± SD (n) | controller CPU, % of one core |
|---|---|---|---|---|---|---|---|
| 2 | 0/10 → 10/10 | +1.000 [+0.608, +1.000] | 0/10 → 10/10 | 0/10 → 8/10 | 8/10 → 0/10 | 3.92 ± 0.52 (10) | 5.50 → 8.31 |
| 4 | 0/10 → 10/10 | +1.000 [+0.608, +1.000] | 0/10 → 9/10 | 0/10 → 9/10 | 10/10 → 0/10 | 3.48 ± 1.05 (10) | 7.67 → 11.27 |

Control scenario (UDP flood with 200 new flows/s, same cells): restored independent → shared 2 controllers 10/10 → 10/10; 4 controllers 9/10 → 10/10.
