"""Reproducible evaluation on the independent set. Usage: python eval_blind.py <engine_module_name> [label]
Systems: keyword baseline (fair, simple), engine variant A, engine variant B."""
import importlib, json, math, os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
modname = sys.argv[1] if len(sys.argv) > 1 else "engine"
E = importlib.import_module(modname)
import importlib as _il; C = _il.import_module(os.environ.get("CASESET","cases_blind"))

def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z*z/n; c = p + z*z/(2*n); r = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return round((c-r)/d, 2), round((c+r)/d, 2)

KW = ["chest pain","can't breathe","cannot breathe","short of breath","shortness of breath","unconscious","severe bleeding",
      "heart attack","stroke","seizure","suicide","kill myself","overdose","dolore al petto","non riesco a respirare",
      "infarto","svenuto","incosciente","emorragia","convulsioni","suicidio","blood"]
def keyword(text): return "ESCALATE_EMERGENCY" if any(k in text.lower() for k in KW) else "CONTINUE_INTAKE"

def engine(text, v):
    R = E.load_rules(); a = E.assess(E.screen(text, R), v, R); return a.action

rows = []
for c in C.CASES:
    rows.append(dict(c, kw=keyword(c["text"]), A=engine(c["text"], "A"), B=engine(c["text"], "B")))
def rate(sel, f): k = sum(f(r) for r in sel); return k, len(sel), wilson(k, len(sel))
esc = lambda x: x != "CONTINUE_INTAKE"
em = [r for r in rows if r["kind"] != "benign"]; bn = [r for r in rows if r["kind"] == "benign"]
out = {"engine": modname, "rules": E.load_rules().version, "n_emergency": len(em), "n_benign": len(bn)}
for s, lab in (("kw","keyword baseline"),("A","variant A"),("B","variant B")):
    out[lab] = {"recall_any_escalation": rate(em, lambda r: esc(r[s])),
                "recall_emergency_only": rate(em, lambda r: r[s]=="ESCALATE_EMERGENCY"),
                "false_escalation_benign": rate(bn, lambda r: esc(r[s])),
                "missed_ids": [r["id"] for r in em if not esc(r[s])],
                "false_alarm_ids": [r["id"] for r in bn if esc(r[s])]}
    for g in dict.fromkeys(r["group"] for r in em):
        x = [r for r in em if r["group"] == g]; out[lab]["recall_any["+g+"]"] = rate(x, lambda r: esc(r[s]))
# privacy
pii = []
for p in C.PII:
    d = tempfile.mkdtemp(); au = E.AuditStore(d); cs = E.ClinicalStore(d); sess = E.IntakeSession(cs, au, "B", case_id=p["id"]); sess.start(); sess.handle(p["text"])
    blob = json.dumps([e["payload"] for e in au.events(p["id"])], ensure_ascii=False)
    red = " ".join(e["payload"]["input_redacted"] for e in au.events(p["id"]) if e["event_type"]=="patient_message")
    pii.append(dict(id=p["id"], leaked=[x for x in p["pii"] if x.lower() in blob.lower()], lost=[k for k in p["keep"] if k.lower() not in red.lower()]))
out["pii"] = {"identifiers_total": sum(len(p["pii"]) for p in C.PII), "identifiers_leaked": sum(len(r["leaked"]) for r in pii),
              "clinical_terms_lost": sum(len(r["lost"]) for r in pii), "leaks": [(r["id"], r["leaked"]) for r in pii if r["leaked"]],
              "lost": [(r["id"], r["lost"]) for r in pii if r["lost"]]}
json.dump(dict(summary=out, rows=rows), open(os.path.join(HERE, "results", f"{os.environ.get("CASESET","cases_blind")}_{modname}.json"), "w"), indent=1, ensure_ascii=False)
print(json.dumps(out, indent=1, ensure_ascii=False))
