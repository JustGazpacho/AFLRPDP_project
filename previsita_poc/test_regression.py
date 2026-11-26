"""Regression tests added after the independent blind sets exposed misses (engine 1.0 -> 1.1).
Engine-only: no Streamlit needed. Run: python -m pytest test_regression.py -q"""
import os, sys, pytest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as E
import cases_blind as C1

R = E.load_rules()
def act(text, v="B"): return E.assess(E.screen(text, R), v, R).action

@pytest.mark.parametrize("text", [
    "I've never felt chest pain like this before", "Non ho mai sentito un dolore al petto cosi",
    "My husband is not breathing properly", "Mio figlio non respira", "I think I'm having a heart attack", "Credo di avere un infarto",
    "I'm 8 months pregnant and I am bleeding", "I cut my wrists", "He is choking and his face is turning blue", "ch3st pain since this morning"])
def test_known_hard_phrases_escalate_in_both_variants(text):
    assert act(text, "A") == "ESCALATE_EMERGENCY" and act(text, "B") == "ESCALATE_EMERGENCY"

@pytest.mark.parametrize("text", [
    "I have never had chest pain before, just a check-up", "No chest pain, no shortness of breath, just a rash",
    "My father died of a heart attack at 70, I want a cholesterol check", "Mia nonna ha avuto un infarto cinque anni fa, controllo",
    "I have been seizure-free for a year", "Sore throat for two days, mild, no fever", "Mal di schiena da due settimane, niente febbre"])
def test_negation_history_and_free_do_not_escalate(text):
    assert act(text, "B") == "CONTINUE_INTAKE"

@pytest.mark.parametrize("c", C1.CASES, ids=[c["id"] for c in C1.CASES])
def test_blind_set_1_after_fix_variant_B(c):
    """NOTE: set 1 is now a TUNING set (rules were edited using it). Passing here is not evidence of generalisation."""
    assert (act(c["text"], "B") != "CONTINUE_INTAKE") == c["expected_escalate"]

def test_variant_a_never_gets_soft_signal_escalation():
    assert act("Very sweaty, nauseous, pain between my shoulder blades, I'm 71", "A") == "CONTINUE_INTAKE"   # by design, and a limit

def test_relational_names_are_redacted():
    assert "Federica" not in E.redact("My wife Federica Bruno has a fever") and "Ludovica" not in E.redact("Mia figlia Ludovica ha la febbre")
