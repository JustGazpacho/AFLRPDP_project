# Evaluation (reproducible)
python eval_blind.py engine_v10            # engine 1.0, set 1 (cases_blind)   -> results/cases_blind_engine_v10.json
CASESET=cases_blind2 python eval_blind.py engine   # engine 1.1, set 2 (frozen)  -> results/cases_blind2_engine.json
python -m pytest test_regression.py -q     # 83 regression tests (64 on set 1, which is now a TUNING set)
Set 2 PII rules were adjusted after scoring (3/10 leaked on engine 1.0 rules); set 2 recall was NOT tuned.
