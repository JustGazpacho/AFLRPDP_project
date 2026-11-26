import json,sys
s=json.load(open(sys.argv[1]))["summary"]
print(s["engine"],s["rules"],"emerg",s["n_emergency"],"benign",s["n_benign"])
for k in ("keyword baseline","variant A","variant B"):
    d=s[k]; f=lambda x:f"{x[0]}/{x[1]} {x[2]}"
    print(f"{k:17} any {f(d['recall_any_escalation'])} | emg-only {f(d['recall_emergency_only'])} | FP {f(d['false_escalation_benign'])}")
    print("   missed:",",".join(d["missed_ids"]),"| FP ids:",",".join(d["false_alarm_ids"]))
print("PII",{k:v for k,v in s["pii"].items()})
