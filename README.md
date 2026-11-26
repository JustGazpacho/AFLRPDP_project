# previsita_poc

Proof of concept universitario di un assistente AI per la **pre-visita medica**: raccoglie i sintomi dal paziente (in inglese o italiano), individua i *red flag* con un motore a regole deterministico, protegge i dati personali e obbliga il clinico a una revisione attenta prima di decidere. L'assistente **non fa mai diagnosi**.

---

## 1. Requisiti

| Cosa | Dettaglio |
|---|---|
| Python | 3.12 (versione con cui e' stato provato; il codice usa la sintassi `X \| None`, quindi serve almeno 3.10) |
| `streamlit` | interfaccia web e test UI headless (provato con 1.67) |
| `pandas` | tabelle nell'app e metriche di valutazione (provato con 3.1) |
| `pytest` | test (provato con 9.2) |
| `matplotlib` | solo per il grafico di `python tests.py eval` (provato con 3.11) |
| `cryptography` | **opzionale**: cifra a riposo il vault delle identita'. Senza, il vault funziona ma salva in chiaro (l'app lo segnala; un test viene saltato) |

Il motore (`engine.py`) usa solo la libreria standard: regole incluse nel file, database SQLite, nessun servizio esterno e nessuna chiave API.

## 2. Installazione

Dalla cartella del progetto:

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell)
# python -m venv .venv
# .venv\Scripts\Activate.ps1

pip install streamlit pandas pytest matplotlib cryptography
```

## 3. Comandi da console

### Avviare l'applicazione

```bash
streamlit run app.py
```

### Test

```bash
python -m pytest tests.py -q              # test di controllo (R01->R16) + test UI headless
python -m pytest test_regression.py -q    # 83 test di regressione, solo motore (molto veloce)
python tests.py                           # pytest + valutazione before/after (riscrive results/)
python tests.py eval                      # solo valutazione, senza lanciare pytest
```

### Valutazione sui set "ciechi" (riproducibile)

```bash
python eval_blind.py engine_v10                         # motore 1.0 sul set 1  -> results/cases_blind_engine_v10.json
python eval_blind.py engine                             # motore 1.1 sul set 1  -> results/cases_blind_engine.json
CASESET=cases_blind2 python eval_blind.py engine_v10    # motore 1.0 sul set 2  -> results/cases_blind2_engine_v10.json
CASESET=cases_blind2 python eval_blind.py engine        # motore 1.1 sul set 2  -> results/cases_blind2_engine.json
python show.py results/cases_blind2_engine.json         # riassunto leggibile di un risultato
```
### Variabili d'ambiente (opzionali)

| Variabile | Effetto |
|---|---|
| `PREVISITA_DATA_DIR` | cartella dove salvare i database SQLite (default: `./data`). Utile per provare senza sporcare `data/`, ad esempio `PREVISITA_DATA_DIR=/tmp/pv python -m pytest tests.py -q` |
| `PREVISITA_VAULT_KEY` | chiave Fernet per il vault delle identita'. Se assente, ne viene generata una e salvata in `data/vault.key` |
| `CASESET` | solo per `eval_blind.py`: modulo con i casi (`cases_blind` di default, oppure `cases_blind2`) |

## 4. Cosa fa ogni file `.py`

### Applicazione

| File | Ruolo |
|---|---|
| **`app.py`** | Interfaccia Streamlit (807 righe). Tre ruoli in un'unica demo: il **paziente** che chatta con l'assistente, il **clinico** che rivede i casi e decide, e l'**auditor** che controlla log e metriche. Include il registro dei rischi e la pagina "From law to code" che collega ogni requisito di legge alla riga di codice e al test che lo verifica. Dalla barra laterale si sceglie la variante A o B. Puo' anche lanciare `tests.py` e mostrarne l'esito. |
| **`engine.py`** | **Il cuore del progetto**: motore versione `poc-1.1`, regole `rules-1.1.0`. e' autonomo (regole incluse nel file) ed e' organizzato in sezioni, ognuna legata a un rischio del registro: |
| | 1. *Rules*: regole versionate e con fingerprint, soglie configurabili (R10, R16) |
| | 2. *Text normalisation*: normalizza il testo (omoglifi, caratteri invisibili) e cerca i segnali gestendo le negazioni (R01, R07) |
| | 3. *Input guard*: validazione dell'input, input malformati, screening prompt injection (R07, R10) |
| | 4. *Risk engine*: individua red flag e segnali deboli, separa la rilevazione dalla diagnosi, sceglie l'azione `ESCALATE_EMERGENCY`, `ESCALATE_HUMAN_REVIEW` o `CONTINUE_INTAKE` (R01, R03, R04) |
| | 5. *Privacy*: oscura nomi, telefoni, email, ecc. **prima** che il testo venga scritto nell'audit (R08) |
| | 6. *Stores*: due database separati, `ClinicalStore` (casi clinici) e `AuditStore` (log append-only con catena di hash a prova di manomissione) (R08, R11) |
| | 6b. *Personal-data protection*: pseudonimizzazione, `IdentityVault` cifrato separato, rivelazione identita' con motivazione e audit, cancellazione ed esportazione dati del paziente (R08a/b/c) |
| | 7. *Intake agent*: `IntakeSession`, intervista guidata passo-passo (motivo, esordio, gravita', farmaci, allergie, anamnesi), rifiuta le richieste di diagnosi, genera il riepilogo (R02, R06) |
| | 8. *Clinician review*: `submit_review`, flusso di decisione del clinico **imposto nel codice**, non solo nell'interfaccia: serve aprire la trascrizione, riconoscere ogni red flag, motivare i disaccordi (R05, R12) |
| | 9. *Monitoring*: metriche descrittive di supervisione e operative (R05, R09, R10) |
| **`engine_v10.py`** | Versione precedente del motore (`poc-1.0`, `rules-1.0.0`), tenuta **congelata** come riferimento per il confronto prima/dopo. Non e' usata dall'app. |

### Test e valutazione

| File | Ruolo |
|---|---|
| **`tests.py`** | Due funzioni in un file. (1) **Test pytest**: i test di controllo (nomi come `test_R01_...`, `test_R08a_...`, ecc., richiamati dal registro dei rischi) e i test UI headless di Streamlit (`AppTest`). (2) **Valutazione** (`main()`): confronta un agente *baseline* a parole chiave con il motore sui set DEV (60 casi) e HELD-OUT (70 casi), calcolando recall, falsi allarmi, PII perse, successo delle prompt injection, ecc. con intervalli di Wilson al 95%. Genera i file in `results/`. Baseline e dataset sono incorporati nel file: non servono altri moduli. |
| **`test_regression.py`** | 83 test di regressione solo sul motore (senza Streamlit), aggiunti dopo che i set ciechi avevano evidenziato mancati allarmi (motore 1.0 -> 1.1): frasi difficili che devono scalare, negazioni/storia clinica che non devono scalare, ridazione dei nomi relazionali. Il set 1 qui e' ormai un set di *tuning*, quindi passarlo non prova la generalizzazione. |
| **`eval_blind.py`** | Valuta un motore (`engine` o `engine_v10`) su un set cieco: confronta baseline a parole chiave, variante A e variante B, e verifica anche la privacy (identificatori persi nell'audit, termini clinici distrutti dalla redazione). Salva il JSON in `results/`. |
| **`cases_blind.py`** | Set cieco 1: casi sintetici scritti da un autore diverso da quello delle regole, **prima** di modificarle (emergenze, casi benigni, test PII). Dopo la correzione del motore e' diventato un set di tuning. |
| **`cases_blind2.py`** | Set cieco 2: scritto **dopo** il congelamento del motore 1.1. Le regole PII sono state corrette dopo la misurazione, il recall **non** e' stato ottimizzato su questo set. |
| **`show.py`** | Piccolo script: stampa un riassunto leggibile (recall, falsi allarmi, casi mancati, PII) di un JSON prodotto da `eval_blind.py`. |

### Variante A e variante B

Sono due configurazioni dello stesso motore, confrontate in valutazione:

- **A**: solo rilevazione dei red flag, messaggio di emergenza fisso, nessuna proposta di urgenza e nessun punteggio sui segnali deboli.
- **B**: in piu' propone un livello di urgenza (routine / soon / emergency) e manda al clinico i casi con piu' segnali deboli o con contesto a rischio (es. eta' >= 65). La decisione resta sempre del clinico.

## 5. Cartelle di dati

| Percorso | Contenuto |
|---|---|
| `data/` | Database SQLite creati dall'app (`clinical.db`, `audit.db`, `identity.db`) e `vault.key`. **Contengono dati di prova**: per ripartire da zero basta cancellarli. Non committare mai `vault.key` in un repository. |
| `results/` | Output della valutazione: `metrics.csv/.md`, `per_case.csv`, `variant_ablation.csv`, `risk_before_after.png`, `audit_log_*.json` e i JSON di `eval_blind.py`. `README_eval.md` riassume i comandi di riproduzione. |
| `.pytest_cache/`, `__pycache__/` | File generati automaticamente: si possono eliminare. |

## 6. Problemi noti (stato attuale del codice)

Provato in un ambiente pulito (Python 3.12, versioni dei pacchetti indicate sopra):

- `test_regression.py`: **83/83 passano**. L'app Streamlit parte correttamente.
- `tests.py`: **62 passano, 3 falliscono**, tutti legati al passaggio da motore 1.0 a 1.1:
  - `test_rules_version_and_changelog` si aspetta ancora `rules-1.0.0`, ma ora la versione e' `rules-1.1.0`.
  - `test_R03_homograph_cannot_fake_a_supported_language` restituisce `it` invece di `unsupported`.
  - `test_R09_new_patterns_do_not_break_negation_or_benign` con il testo *"My chest does not hurt, I just want to renew my prescription."* porta a `ESCALATE_EMERGENCY` invece di `CONTINUE_INTAKE`: e' un **falso allarme reale** introdotto dai nuovi pattern 1.1, non solo un test da aggiornare.
- Poiche' `python tests.py` si ferma se pytest fallisce, finche' questi 3 test non sono sistemati la valutazione si lancia con `python tests.py eval`.
- Nei commenti compare `docs/risk_to_code.md`, ma quella cartella non e' presente nel progetto.
- Limiti gia' documentati nel codice: la redazione dei nomi non cuciti a un'indicazione esplicita puo' lasciar passare nomi sconosciuti (`test_R08_known_limit_uncued_unknown_name_leaks`), e la variante A non scala sui soli segnali deboli.
