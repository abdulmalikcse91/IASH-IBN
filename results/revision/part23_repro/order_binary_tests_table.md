| switches | outcome | K1 first: K1, K3 of n (pairs −/+) | K3 first: K1, K3 of n (pairs −/+) | Fisher p | discordant pairs |
|---|---|---|---|---|---|
| 8 | detected_any | 18, 18 of 18 (0/0) | 16, 17 of 17 (0/1) | 0.486 | 8|intent_policy_violation|2 |
| 8 | detected_classifier | 16, 16 of 18 (0/0) | 14, 14 of 17 (0/0) | 1 | — |
| 8 | detected_drift | 2, 2 of 18 (0/0) | 2, 3 of 17 (0/1) | 0.486 | 8|intent_policy_violation|2 |
| 8 | missed | 0, 0 of 18 (0/0) | 1, 0 of 17 (1/0) | 0.486 | 8|intent_policy_violation|2 |
| 8 | contained | 18, 18 of 18 (0/0) | 17, 15 of 17 (2/0) | 0.229 | 8|repetition|4; 8|repetition|5 |
| 8 | restored | 18, 18 of 18 (0/0) | 17, 15 of 17 (2/0) | 0.229 | 8|repetition|4; 8|repetition|5 |
| 8 | legit_restricted | 1, 0 of 18 (1/0) | 1, 0 of 17 (1/0) | 1 | 8|syn_flood|5; 8|intent_policy_violation|2 |
| 8 | legit_blocked | 1, 0 of 18 (1/0) | 0, 0 of 17 (0/0) | 1 | 8|syn_flood|5 |
| 8 | premature | 1, 0 of 18 (1/0) | 1, 0 of 17 (1/0) | 1 | 8|syn_flood|5; 8|intent_policy_violation|2 |
| 8 | legit_rule_left | 0, 0 of 18 (0/0) | 1, 0 of 17 (1/0) | 0.486 | 8|intent_policy_violation|2 |
| 8 | all_legit | 18, 18 of 18 (0/0) | 16, 17 of 17 (0/1) | 0.486 | 8|intent_policy_violation|2 |
| 100 | detected_any | 7, 7 of 7 (0/0) | 7, 7 of 7 (0/0) | 1 | — |
| 100 | detected_classifier | 6, 6 of 7 (0/0) | 6, 6 of 7 (0/0) | 1 | — |
| 100 | detected_drift | 1, 1 of 7 (0/0) | 1, 1 of 7 (0/0) | 1 | — |
| 100 | missed | 0, 0 of 7 (0/0) | 0, 0 of 7 (0/0) | 1 | — |
| 100 | contained | 7, 7 of 7 (0/0) | 7, 7 of 7 (0/0) | 1 | — |
| 100 | restored | 7, 7 of 7 (0/0) | 7, 7 of 7 (0/0) | 1 | — |
| 100 | legit_restricted | 4, 0 of 7 (4/0) | 3, 0 of 7 (3/0) | 1 | 100|intent_policy_violation|1; 100|port_scan|1; 100|syn_flood|1; 100|unauthorized_access|1; 100|intent_policy_violation|2; 100|port_scan|2; 100|repetition|2 |
| 100 | legit_blocked | 3, 0 of 7 (3/0) | 2, 0 of 7 (2/0) | 1 | 100|intent_policy_violation|1; 100|syn_flood|1; 100|unauthorized_access|1; 100|port_scan|2; 100|repetition|2 |
| 100 | premature | 4, 0 of 7 (4/0) | 3, 0 of 7 (3/0) | 1 | 100|intent_policy_violation|1; 100|port_scan|1; 100|syn_flood|1; 100|unauthorized_access|1; 100|intent_policy_violation|2; 100|port_scan|2; 100|repetition|2 |
| 100 | legit_rule_left | 2, 0 of 7 (2/0) | 1, 0 of 7 (1/0) | 1 | 100|port_scan|1; 100|syn_flood|1; 100|intent_policy_violation|2 |
| 100 | all_legit | 5, 7 of 7 (0/2) | 6, 7 of 7 (0/1) | 1 | 100|port_scan|1; 100|syn_flood|1; 100|intent_policy_violation|2 |
| all | detected_any | 25, 25 of 25 (0/0) | 23, 24 of 24 (0/1) | 0.49 | 8|intent_policy_violation|2 |
| all | detected_classifier | 22, 22 of 25 (0/0) | 20, 20 of 24 (0/0) | 1 | — |
| all | detected_drift | 3, 3 of 25 (0/0) | 3, 4 of 24 (0/1) | 0.49 | 8|intent_policy_violation|2 |
| all | missed | 0, 0 of 25 (0/0) | 1, 0 of 24 (1/0) | 0.49 | 8|intent_policy_violation|2 |
| all | contained | 25, 25 of 25 (0/0) | 24, 22 of 24 (2/0) | 0.235 | 8|repetition|4; 8|repetition|5 |
| all | restored | 25, 25 of 25 (0/0) | 24, 22 of 24 (2/0) | 0.235 | 8|repetition|4; 8|repetition|5 |
| all | legit_restricted | 5, 0 of 25 (5/0) | 4, 0 of 24 (4/0) | 1 | 8|syn_flood|5; 100|intent_policy_violation|1; 100|port_scan|1; 100|syn_flood|1; 100|unauthorized_access|1; 8|intent_policy_violation|2; 100|intent_policy_violation|2; 100|port_scan|2; 100|repetition|2 |
| all | legit_blocked | 4, 0 of 25 (4/0) | 2, 0 of 24 (2/0) | 0.667 | 8|syn_flood|5; 100|intent_policy_violation|1; 100|syn_flood|1; 100|unauthorized_access|1; 100|port_scan|2; 100|repetition|2 |
| all | premature | 5, 0 of 25 (5/0) | 4, 0 of 24 (4/0) | 1 | 8|syn_flood|5; 100|intent_policy_violation|1; 100|port_scan|1; 100|syn_flood|1; 100|unauthorized_access|1; 8|intent_policy_violation|2; 100|intent_policy_violation|2; 100|port_scan|2; 100|repetition|2 |
| all | legit_rule_left | 2, 0 of 25 (2/0) | 2, 0 of 24 (2/0) | 1 | 100|port_scan|1; 100|syn_flood|1; 8|intent_policy_violation|2; 100|intent_policy_violation|2 |
| all | all_legit | 23, 25 of 25 (0/2) | 22, 24 of 24 (0/2) | 1 | 100|port_scan|1; 100|syn_flood|1; 8|intent_policy_violation|2; 100|intent_policy_violation|2 |
