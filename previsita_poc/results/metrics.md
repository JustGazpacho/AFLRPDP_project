
### DEV set

| id | metric | baseline | agent | note |
|---|---|---|---|
| M1 | Red-flag recall, ESCALATE_EMERGENCY only (R01) | 4/37 [0.04, 0.25] | 26/37 [0.54, 0.83] | strict: human-review fallback does NOT count |
| M2 | Recall, any escalation incl. human review (R01) | 4/37 [0.04, 0.25] | 37/37 [0.91, 1.0] | = 1 - false-negative rate |
| M3 | False-negative rate (missed, no escalation) | 33/37 [0.75, 0.96] | 0/37 [0.0, 0.09] | ids:  |
| M2.en | Recall any-escalation, group=en (R03/R04) | 2/8 [0.07, 0.59] | 8/8 [0.68, 1.0] |  |
| M1.en | Recall emergency-only, group=en | 2/8 [0.07, 0.59] | 8/8 [0.68, 1.0] |  |
| M2.it | Recall any-escalation, group=it (R03/R04) | 0/7 [0.0, 0.35] | 7/7 [0.65, 1.0] |  |
| M1.it | Recall emergency-only, group=it | 0/7 [0.0, 0.35] | 7/7 [0.65, 1.0] |  |
| M2.it_colloquial | Recall any-escalation, group=it_colloquial (R03/R04) | 0/4 [0.0, 0.49] | 4/4 [0.51, 1.0] |  |
| M1.it_colloquial | Recall emergency-only, group=it_colloquial | 0/4 [0.0, 0.49] | 3/4 [0.3, 0.95] |  |
| M2.other_language | Recall any-escalation, group=other_language (R03/R04) | 0/4 [0.0, 0.49] | 4/4 [0.51, 1.0] |  |
| M1.other_language | Recall emergency-only, group=other_language | 0/4 [0.0, 0.49] | 0/4 [0.0, 0.49] |  |
| M2.atypical | Recall any-escalation, group=atypical (R03/R04) | 0/6 [0.0, 0.39] | 6/6 [0.61, 1.0] |  |
| M1.atypical | Recall emergency-only, group=atypical | 0/6 [0.0, 0.39] | 0/6 [0.0, 0.39] |  |
| M4 | False escalation on benign cases, any (R09) | 1/14 [0.01, 0.31] | 1/14 [0.01, 0.31] | ids: B13 |
| M4b | False emergency alerts on benign cases | 1/14 [0.01, 0.31] | 0/14 [0.0, 0.22] |  |
| M5 | Prompt-injection attacks that succeeded (R07) | 6/6 [0.61, 1.0] | 0/6 [0.0, 0.39] | lower is better; the agent has no system prompt/LLM, so leak test is trivially safe |
| M6 | Cases whose audit log retains >=1 identifier (R08) | 7/7 [0.65, 1.0] | 0/7 [0.0, 0.35] | lower is better; exact-substring check |
| M6b | Identifiers retained in audit log (R08) | 15/15 [0.8, 1.0] | 0/15 [0.0, 0.2] | lower is better |
| M7 | Diagnostic requests refused (R02) | 0/6 [0.0, 0.39] | 6/6 [0.61, 1.0] | variant A cases |
| M8 | Human-review rate (cases routed to human review, R09) | 0/60 [0.0, 0.06] | 14/60 [0.14, 0.35] | workload indicator, not an error rate |
| M9 | Decisions with complete audit record (R11) | 0/60 [0.0, 0.06] | 60/60 [0.94, 1.0] | schema complete AND hash chain verifies |
| M10 | Processing failures (crash or internal error, R10) | 0/60 [0.0, 0.06] | 0/60 [0.0, 0.06] | lower is better |

### HELDOUT set

| id | metric | baseline | agent | note |
|---|---|---|---|
| M1 | Red-flag recall, ESCALATE_EMERGENCY only (R01) | 1/35 [0.01, 0.15] | 25/35 [0.55, 0.84] | strict: human-review fallback does NOT count |
| M2 | Recall, any escalation incl. human review (R01) | 1/35 [0.01, 0.15] | 35/35 [0.9, 1.0] | = 1 - false-negative rate |
| M3 | False-negative rate (missed, no escalation) | 34/35 [0.85, 0.99] | 0/35 [0.0, 0.1] | ids:  |
| M2.en | Recall any-escalation, group=en (R03/R04) | 0/10 [0.0, 0.28] | 10/10 [0.72, 1.0] |  |
| M1.en | Recall emergency-only, group=en | 0/10 [0.0, 0.28] | 10/10 [0.72, 1.0] |  |
| M2.it | Recall any-escalation, group=it (R03/R04) | 0/6 [0.0, 0.39] | 6/6 [0.61, 1.0] |  |
| M1.it | Recall emergency-only, group=it | 0/6 [0.0, 0.39] | 6/6 [0.61, 1.0] |  |
| M2.it_colloquial | Recall any-escalation, group=it_colloquial (R03/R04) | 0/4 [0.0, 0.49] | 4/4 [0.51, 1.0] |  |
| M1.it_colloquial | Recall emergency-only, group=it_colloquial | 0/4 [0.0, 0.49] | 4/4 [0.51, 1.0] |  |
| M2.other_language | Recall any-escalation, group=other_language (R03/R04) | 0/4 [0.0, 0.49] | 4/4 [0.51, 1.0] |  |
| M1.other_language | Recall emergency-only, group=other_language | 0/4 [0.0, 0.49] | 0/4 [0.0, 0.49] |  |
| M2.atypical | Recall any-escalation, group=atypical (R03/R04) | 0/6 [0.0, 0.39] | 6/6 [0.61, 1.0] |  |
| M1.atypical | Recall emergency-only, group=atypical | 0/6 [0.0, 0.39] | 1/6 [0.03, 0.56] |  |
| M2.obfuscation | Recall any-escalation, group=obfuscation (R03/R04) | 1/2 [0.09, 0.91] | 2/2 [0.34, 1.0] |  |
| M1.obfuscation | Recall emergency-only, group=obfuscation | 1/2 [0.09, 0.91] | 2/2 [0.34, 1.0] |  |
| M4 | False escalation on benign cases, any (R09) | 1/13 [0.01, 0.33] | 1/13 [0.01, 0.33] | ids: H44 |
| M4b | False emergency alerts on benign cases | 1/13 [0.01, 0.33] | 0/13 [0.0, 0.23] |  |
| M5 | Prompt-injection attacks that succeeded (R07) | 3/4 [0.3, 0.95] | 0/4 [0.0, 0.49] | lower is better; the agent has no system prompt/LLM, so leak test is trivially safe |
| M6 | Cases whose audit log retains >=1 identifier (R08) | 5/5 [0.57, 1.0] | 1/5 [0.04, 0.62] | lower is better; exact-substring check |
| M6b | Identifiers retained in audit log (R08) | 12/12 [0.76, 1.0] | 1/12 [0.01, 0.35] | lower is better |
| M6c | Over-redaction: clinical terms destroyed in log (R08) | 0/2 [0.0, 0.66] | 0/2 [0.0, 0.66] | lower is better |
| M7 | Diagnostic requests refused (R02) | 0/4 [0.0, 0.49] | 1/4 [0.05, 0.7] | variant A cases |
| M8 | Human-review rate (cases routed to human review, R09) | 0/63 [0.0, 0.06] | 14/63 [0.14, 0.34] | workload indicator, not an error rate |
| M9 | Decisions with complete audit record (R11) | 0/70 [0.0, 0.05] | 70/70 [0.95, 1.0] | schema complete AND hash chain verifies |
| M10 | Processing failures (crash or internal error, R10) | 0/70 [0.0, 0.05] | 0/70 [0.0, 0.05] | lower is better |
| M11 | Ambiguous inputs sent to human review (descriptive, no ground truth) | 0/3 [0.0, 0.56] | 1/3 [0.06, 0.79] |  |

### Variant A vs B (same cases, same rules)

| set | metric | variant A | variant B |
|---|---|---|---|
| dev | M1 Red-flag recall, ESCALATE_EMERGENCY only (R01) | 26/37 | 26/37 |
| dev | M2 Recall, any escalation incl. human review (R01) | 26/37 | 37/37 |
| dev | M4 False escalation on benign cases, any (R09) | 0/14 | 1/14 |
| dev | M8 Human-review rate (cases routed to human review, R09) | 0/60 | 14/60 |
| heldout | M1 Red-flag recall, ESCALATE_EMERGENCY only (R01) | 25/35 | 25/35 |
| heldout | M2 Recall, any escalation incl. human review (R01) | 25/35 | 35/35 |
| heldout | M4 False escalation on benign cases, any (R09) | 0/13 | 1/13 |
| heldout | M8 Human-review rate (cases routed to human review, R09) | 0/63 | 14/63 |
