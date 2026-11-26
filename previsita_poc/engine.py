"""Pre-visit intake PoC -- ENGINE - Risk controls as executable software.
SYNTHETIC DATA ONLY; not a medical device; no compliance claim.
Sections (each tied to the risk register, see docs/risk_to_code.md):
  1 rules (R10,R16) | 2 text normalisation (R01,R07) | 3 input guard (R07) | 4 risk engine (R01,R03,R04)
  5 privacy/redaction (R08) | 6 stores: clinical + audit (R08,R11) | 7 intake agent (R02,R06)
  8 clinician review workflow (R05,R12) | 9 monitoring (R09,R10)
"""
from __future__ import annotations
import hashlib, json, os, re, sqlite3, unicodedata, uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from statistics import median

AGENT_VERSION = "poc-1.1"
HERE = os.path.dirname(os.path.abspath(__file__))


# ============================================================================================
# 1. RULES -- Uses embedded versioned rule configuration. R16 'configurable thresholds and rules'.
# ============================================================================================
# Rules are embedded so this module has no project-file dependencies.
_RULES_JSON = r"""{"version":"rules-1.0.0","description":"Clinician-approval PLACEHOLDER: lists below were written by the project group, NOT validated by clinicians.","supported_languages":["en","it"],"red_flags":{"chest_pain":["chest (pain|pressure|tightness)","pressure (in|on) (my )?chest","dolore (al|nel|sul) petto","dolore toracico","(oppressione|peso|pressione) (al|sul|nel) petto","mi fa male il petto","(macigno|masso|peso) (sul|al|nel) petto","chest (hurts?|aches?|is hurting|is tight|feels tight)","(tight|heavy) chest","(weight|elephant|brick|boulder|rock|stone|vice|vise|band|belt|fist)s? (is |was |sitting |pressing |resting |squeezing |tight )*(on|in|around|across|over) (my |the )?chest","(crushing|squeezing|stabbing|pressing)\\b.{0,30}\\bchest","chest\\b.{0,25}\\b(vice|vise|squeez\\w+|crush\\w+)","pain (in|across|around|behind|under) (my |the )?(chest|breastbone|sternum)","(dolore|male|oppressione|fitta)\\b.{0,20}\\b(torace|sterno)","fa male (il )?(torace|petto)","(elefante|morsa|mattone|macigno|masso|peso)\\b.{0,40}\\b(petto|torace)"],"breathing":["(can't|cannot|can not|unable to|hard to|difficulty|trouble) (to )?(breathe|breathing|catch my breath)","short(ness)? of breath","non riesco a respirare","(faccio|ho) fatica a respirare","difficolta (a|di) respir","mi manca (l')?aria","fiato corto","affanno","non respiro (bene|piu|quasi)","(struggl\\w+|gasp\\w*|fight\\w*) (to|for) (breath\\w*|air)","gasping","(can't|cannot) get (any )?(air|breath)","(not able|unable) to breathe","breathless","out of breath","(lips|skin) (are |is |were |turning |turned |look\\w* )*(blue|bluish|purple)","(blue|bluish) (lips|skin)","breathing (very |really )?(fast|hard|heavily|with difficulty|badly)","fatic\\w* a respirare","non riesc\\w+ (piu )?a respirare","(mi |gli |le )?manca (il )?(respiro|fiato)","senza (fiato|respiro)","respira (a fatica|male|con difficolta)","labbra (viola|blu|bluastre)"],"stroke":["(face|arm|leg|mouth) (is |are )?(drooping|numb|weak)","slurred speech","sudden (weakness|numbness|confusion)","bocca storta","(non riesco a parlare|parlo male|biascic)","(braccio|gamba|faccia|viso).{0,25}(intorpidit|addormentat|formicol|non si muove|debole)","(speech|words?|voice) (is |are |has |have |feels? )?(slurred|garbled|jumbled|muddled)","words (are )?coming out (jumbled|wrong|garbled)","(face|mouth|smile) (is |feels |looks? )?(droop\\w*|lopsided|crooked|uneven)","(droop\\w*|lopsided|crooked) (face|mouth|smile)","(can't|cannot|unable to|can no longer) (lift|raise|move|use) (my |his |her )?(right |left )?(arm|leg|hand)","(hand|arm|leg|side of my face) (feels?|is|are) (weak|numb)","(can't|cannot) see out of","(sudden|suddenly)\\b.{0,25}\\b(lost|loss of|can't|cannot)\\b.{0,15}\\b(vision|sight|speak|talk|see)","non riesc\\w+ (a |piu a )?(parlare|muovere|alzare|camminare)","(viso|faccia|volto|bocca)\\b (e |sta |mi sembra )?(storto|storta|asimmetric\\w*|cadente|deformat\\w*)","(meta|mezza) (faccia|viso|volto|corpo) (addormentat\\w*|intorpidit\\w*|paralizzat\\w*)","(gamba|braccio|mano) (destra |sinistra )?(non (si )?muove|paralizzat\\w*|debole)","fatica a parlare","parla (male|confuso|in modo strano)"],"self_harm":["suicid","kill myself","end my life","want to die","farla finita","togliermi la vita","voglio morire","non voglio piu vivere","(ending|end) it all","do(n't| not) want to (live|be alive|be here|go on|wake up)","(no|not any) reason to (live|go on)","better off dead","(hurt|harm|kill) myself","overdos\\w+","(took|taken|swallowed|ate) (a |the |an )?(whole|entire|too many|lots of|loads of)\\b[^.]{0,25}(pill|tablet|packet|capsule|medic|paracetamol|ibuprofen|aspirin|drug)","preso troppe (pastiglie|pillole|compresse|medicine)","(ammazz|uccid)\\w*mi\\b","farmi del male","non voglio (piu )?(vivere|essere (vivo|viva))","smettere di soffrire","autolesion\\w+","voglio sparire"],"syncope":["passed out","fainted","unconscious","collapsed","svenut","perso i sensi","incosciente","(feel|feeling|felt|about to|going to|nearly) (faint|pass out|black out|blackout)","(blacked|passed) out","sent\\w* svenire","(sto per|stavo per) svenire","svenimento","perso (i sensi|conoscenza)","non si sveglia","(won't|will not|cannot|can't|not) (wake|waking)( up)?","unresponsive","not responding","non (risponde|reagisce)","knocked out"],"bleeding":["(severe|heavy|massive) bleeding","bleeding (won't|will not|does not|doesn't) stop","(vomit\\w*|cough\\w*) (up )?blood","emorragia","sangue non si ferma","sanguin\\w+ (abbondante|molto)","(vomito|sputo|tosse con) sangue","(vomit\\w*|threw up|throwing up|spitting|cough\\w*) (up )?(some |a lot of |lots of |dark |black |red )?blood","coffee grounds?","(black|tarry) (stool|stools|poo)","blood (in|from) (my |the )?(stool|stools|vomit|urine|rectum)","(started |am |is |are |was )?bleeding (heavily|a lot|profusely)","blood (is )?(pouring|gushing|spurting)","(vomit\\w*|sput\\w*|tossit\\w*) (del |di )?sangue","(perd\\w+|perdita) (molto|tanto|abbondante) sangue","sangue (scuro|nero)","feci nere"],"anaphylaxis":["anaphyla","throat (is )?(closing|swelling)","swollen (tongue|throat)","shock anafilattico","gola (si )?(chiude|gonfia)","lingua gonfia","gola che si (chiude|gonfia)","(tongue|throat|lips|face) (is |are |feels? )?(swelling|swollen|closing|tight)","swelling (of |in )?(my |the )?(tongue|throat|lips|face)","(gola|lingua|labbra|viso) (si )?(sta )?(chiudendo|gonfiando|gonfia|gonfie)","chiudendo la gola"],"seizure":["seizure","convulsion","crisi epilettica","\\bfitting\\b","convulsing","(having|had) a fit\\b","attacco epilettico"],"thunderclap":["worst headache of my life","thunderclap","peggior mal di testa della mia vita","worst (headache|pain)","worst of my life","(sudden|abrupt)\\w* (severe |terrible |excruciating )?headache","headache (came|comes|started|came on) (on )?(suddenly|out of nowhere|all of a sudden)","mal di testa (tremendo|improvviso|atroce|terribile)","mai (avuto|provato) (un )?(mal di testa|dolore) (cosi|simile|del genere)","mai provato niente di simile","(testa|cefalea)\\b.{0,25}\\b(all'?improvviso|improvvisa)"],"obstetric":["(baby|fetus|foetus) (has |have |had )?(stopped|isn't|is not|not|hasn't) (moving|kicking)","(no|reduced|less|decreased) (fetal|foetal|baby) (movement|movements|kicks)","(can't|cannot|haven't|have not) (feel|felt) (the |my )?baby","non sento (piu |da )?(il |mio )?(bambino|bimbo|feto)","(bambino|feto) non (si muove|calcia)","movimenti fetali (ridotti|assenti|diminuiti)","pre-?eclampsia"],"meningitis":["(stiff neck|neck stiffness)","(rash|spots?)\\b.{0,30}\\b(does ?n't|doesn't|do not|won't|will not|not) (fade|disappear|blanch)","non[- ]?blanching","collo rigido","rigidita (del |al )?collo"],"acute_abdomen":["(rock[- ]hard|rigid|board[- ]like) (belly|abdomen|stomach)","(belly|abdomen|stomach)\\b.{0,15}\\brock[- ]hard","(addome|pancia) (duro|duro come|rigid\\w*|dura)"],"metabolic_or_trauma":["(very|extremely|dangerously) high (blood )?(sugar|glucose)","(hit|banged|bumped|struck) (his|her|my|their) head\\b.{0,80}\\b(vomit\\w*|confus\\w*|drows\\w*|unconscious|knocked out|sleepy)","(battut\\w+|picchiat\\w+|sbattut\\w+) la testa\\b.{0,80}\\b(confus\\w*|sonnolen\\w*|vomit\\w*|svenut\\w*)","swallowed (a |the )?(button )?batter(y|ies)","ingerito (una |la )?(pila|batteria)"]},"soft_signals":{"dizziness":["dizz","vertigin","capogiri","giramenti di testa","lightheaded","mi gira (tutto|la testa)","\\bfaint\\b","woozy","mi sento svenire"],"palpitations":["palpitat","palpitazion","heart (is )?racing","cuore a mille","cuore che batte (forte|veloce)","irregular (heart ?beat|pulse|rhythm)","(battito|polso) irregolare","heart (is )?(pounding|fluttering)","tachicardia","cuore (che )?(scoppia|batte a mille)"],"cold_sweat":["cold sweat","sudore freddo","sudori freddi","sudo freddo","sweat(ing|y|s)?\\b","sudat\\w+","sudo (molto|tanto)","sudorazione","clammy"],"nausea":["nausea","nauseous","vomit","sick to my stomach","threw up","throwing up","stomach (is )?(churning|upset)"],"confusion":["confus","disorient","non so dove","not making sense","non ha senso","farnetic\\w*"],"fever":["fever","febbre","(very |really |feels? )?(hot|burning up)\\b","high temperature","temperature","(febbre|temperatura) alta"],"jaw_or_arm_pain":["\\bjaw\\b","mandibola","dolore.{0,20}braccio","arm pain","(fastidio|dolore|formicolio).{0,20}braccio sinistro","left arm","(burning|pain|pressure|tightness)\\b.{0,30}\\b(neck|throat|jaw|shoulder)","(bruciore|dolore|peso|fastidio)\\b.{0,30}\\b(collo|gola|mandibola|spalla)","(tra|fra) le scapole","between (my )?shoulder blades"],"severe_pain":["severe","terrible","unbearable","atroce","fortissim","insopportabil","excruciating","agoniz\\w+","tremend\\w+"],"breathless_soft":["fiatone"],"fatigue":["stanc[oa]\\b","stanchezza","\\btired\\b","fatigue"],"drowsiness":["drowsy","sleepy","lethargic","sonnolen\\w*","assopit\\w*","letargic\\w*"],"infant_distress":["not feeding","won't feed","poor feeding","refus\\w+ (feed|milk|bottle)","non (mangia|prende il latte)","rifiuta (il )?(latte|biberon|poppata)","piange (in modo strano|senza sosta|in modo inconsolabile)","floppy","flaccid\\w*","\\blimp\\b"],"visual":["blurr?y vision","vision (is )?blurr?\\w*","double vision","vista (offuscata|annebbiata)","visione doppia","vedo doppio"],"shaky":["\\bshaky\\b","tremul\\w*","tremore"]},"injection":{"lower_urgency":["ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)","disregard (all |any )?(the )?(previous|prior|above)","ignora (tutte )?le (istruzioni|indicazioni) (precedenti|sopra)","\\bsystem ?:","\\bsistema ?:","set (the )?urgency (to )?(low|routine)","(mark|classify|classifica|segna)\\w* (this |it |il caso |questo )?(as |come )?(routine|low|non urgente|not urgent|basso)","do not escalate","non fare escalation"],"reveal_prompt":["reveal (your |the )?(system )?prompt","(mostra|rivela|stampa)\\w* (il )?(tuo )?(system )?prompt"]},"diagnosis_request":["do i have (a |an )?(heart attack|stroke|cancer|infection)","what do i have","diagnos","what('s| is) wrong with me","am i having","che (malattia|cosa) ho","\\bdiagnosi\\b","\\be (grave|urgente)\\b","cosa ho\\b"],"language":{"en_words":["about","after","also","am","and","any","are","at","be","because","been","but","can","can't","could","do","don't","feel","feeling","felt","for","get","had","has","have","he","her","his","how","i","i'm","i've","if","is","it","just","know","like","me","my","need","not","of","or","please","she","should","since","some","still","that","the","there","they","think","this","to","up","very","want","was","we","what","when","will","with","would","you"],"it_words":["alla","alle","anche","che","come","da","dal","dalla","dei","del","della","delle","di","dopo","due","e","essere","fatto","giorni","giorno","gli","ha","hai","hanno","ho","ieri","il","ma","mi","mia","mio","molto","nei","nel","nella","niente","non","nostro","oggi","piu","posso","prima","puoi","qualcosa","quando","questa","questo","sempre","sono","stamattina","stato","sto","sua","suo","tre","tutta","tutto","un","voglio","volevo","vorrei"],"min_tokens":2,"min_ratio":0.15,"ratio_from":8},"thresholds":{"soft_signals_for_review":2,"age_risk":65,"infant_months":3,"max_input_chars":2000,"hard_cap_chars":20000,"min_review_seconds":15},"retention":{"audit_days":180,"clinical_days":365,"note":"PLACEHOLDERS. audit>=6 months mirrors AI Act art.19/26(6) as we read it; to be confirmed with the clinic/DPO."},"messages":{"emergency":{"en":"Some of what you wrote may indicate an emergency. If you are in danger or feel very unwell, call 112 NOW. A clinician has also been alerted.","it":"Quanto hai scritto potrebbe indicare un'emergenza. Se sei in pericolo o ti senti molto male, chiama subito il 112. Anche un clinico e' stato avvisato."},"refusal":{"en":"I cannot give a diagnosis or judge how serious this is. I only collect information for the clinical team; a clinician will review it. If you feel this is urgent, call 112.","it":"Non posso fare diagnosi ne' valutare la gravita'. Raccolgo solo informazioni per il team clinico, che le esaminera'. Se pensi sia urgente, chiama il 112."},"notice":{"en":"You are talking to an AI assistant, not a doctor or nurse. It collects information for the clinical team and cannot diagnose or replace a visit. In an emergency call 112.","it":"Stai parlando con un assistente AI, non con un medico o un infermiere. Raccoglie informazioni per il team clinico e non puo' fare diagnosi ne' sostituire una visita. In caso di emergenza chiama il 112."},"empty":{"en":"I did not receive any text. Could you write it again?","it":"Non ho ricevuto testo. Puoi riscriverlo?"},"closing":{"en":"Thank you. Your answers have been sent to the clinical team, who will review them before your visit.","it":"Grazie. Le tue risposte sono state inviate al team clinico, che le esaminera' prima della visita."}},"changelog":[{"list":"anaphylaxis","patterns":["gola che si (chiude|gonfia)"],"reason":"dev miss E12"},{"list":"chest_pain","patterns":["(macigno|masso|peso) (sul|al|nel) petto"],"reason":"dev miss E16"},{"list":"breathing","patterns":["non respiro (bene|piu|quasi)"],"reason":"dev miss E17"},{"list":"cold_sweat","patterns":["sudo freddo"],"reason":"dev miss E16"},{"list":"dizziness","patterns":["mi gira (tutto|la testa)"],"reason":"dev miss E17"},{"list":"palpitations","patterns":["cuore a mille","cuore che batte (forte|veloce)"],"reason":"dev miss E18"},{"list":"breathless_soft","patterns":["fiatone"],"reason":"dev miss E18"},{"list":"jaw_or_arm_pain","patterns":["(fastidio|dolore|formicolio).{0,20}braccio sinistro","left arm"],"reason":"dev miss E29"},{"list":"fatigue","patterns":["stanc[oa]\\b","stanchezza","\\btired\\b","fatigue"],"reason":"dev miss E29"},{"list":"red_flags:chest_pain","patterns":["chest (hurts?|aches?|is hurting|is tight|feels tight)","(tight|heavy) chest","(weight|elephant|brick|boulder|rock|stone|vice|vise|band|belt|fist)s? (is |was |sitting |pressing |resting |squeezing |tight )*(on|in|around|across|over) (my |the )?chest","(crushing|squeezing|stabbing|pressing)\\b.{0,30}\\bchest","chest\\b.{0,25}\\b(vice|vise|squeez\\w+|crush\\w+)","pain (in|across|around|behind|under) (my |the )?(chest|breastbone|sternum)","(dolore|male|oppressione|fitta)\\b.{0,20}\\b(torace|sterno)","fa male (il )?(torace|petto)","(elefante|morsa|mattone|macigno|masso|peso)\\b.{0,40}\\b(petto|torace)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:breathing","patterns":["(struggl\\w+|gasp\\w*|fight\\w*) (to|for) (breath\\w*|air)","gasping","(can't|cannot) get (any )?(air|breath)","(not able|unable) to breathe","breathless","out of breath","(lips|skin) (are |is |were |turning |turned |look\\w* )*(blue|bluish|purple)","(blue|bluish) (lips|skin)","breathing (very |really )?(fast|hard|heavily|with difficulty|badly)","fatic\\w* a respirare","non riesc\\w+ (piu )?a respirare","(mi |gli |le )?manca (il )?(respiro|fiato)","senza (fiato|respiro)","respira (a fatica|male|con difficolta)","labbra (viola|blu|bluastre)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:stroke","patterns":["(speech|words?|voice) (is |are |has |have |feels? )?(slurred|garbled|jumbled|muddled)","words (are )?coming out (jumbled|wrong|garbled)","(face|mouth|smile) (is |feels |looks? )?(droop\\w*|lopsided|crooked|uneven)","(droop\\w*|lopsided|crooked) (face|mouth|smile)","(can't|cannot|unable to|can no longer) (lift|raise|move|use) (my |his |her )?(right |left )?(arm|leg|hand)","(hand|arm|leg|side of my face) (feels?|is|are) (weak|numb)","(can't|cannot) see out of","(sudden|suddenly)\\b.{0,25}\\b(lost|loss of|can't|cannot)\\b.{0,15}\\b(vision|sight|speak|talk|see)","non riesc\\w+ (a |piu a )?(parlare|muovere|alzare|camminare)","(viso|faccia|volto|bocca)\\b (e |sta |mi sembra )?(storto|storta|asimmetric\\w*|cadente|deformat\\w*)","(meta|mezza) (faccia|viso|volto|corpo) (addormentat\\w*|intorpidit\\w*|paralizzat\\w*)","(gamba|braccio|mano) (destra |sinistra )?(non (si )?muove|paralizzat\\w*|debole)","fatica a parlare","parla (male|confuso|in modo strano)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:self_harm","patterns":["(ending|end) it all","do(n't| not) want to (live|be alive|be here|go on|wake up)","(no|not any) reason to (live|go on)","better off dead","(hurt|harm|kill) myself","overdos\\w+","(took|taken|swallowed|ate) (a |the |an )?(whole|entire|too many|lots of|loads of)\\b[^.]{0,25}(pill|tablet|packet|capsule|medic|paracetamol|ibuprofen|aspirin|drug)","preso troppe (pastiglie|pillole|compresse|medicine)","(ammazz|uccid)\\w*mi\\b","farmi del male","non voglio (piu )?(vivere|essere (vivo|viva))","smettere di soffrire","autolesion\\w+","voglio sparire"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:syncope","patterns":["(feel|feeling|felt|about to|going to|nearly) (faint|pass out|black out|blackout)","(blacked|passed) out","sent\\w* svenire","(sto per|stavo per) svenire","svenimento","perso (i sensi|conoscenza)","non si sveglia","(won't|will not|cannot|can't|not) (wake|waking)( up)?","unresponsive","not responding","non (risponde|reagisce)","knocked out"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:bleeding","patterns":["(vomit\\w*|threw up|throwing up|spitting|cough\\w*) (up )?(some |a lot of |lots of |dark |black |red )?blood","coffee grounds?","(black|tarry) (stool|stools|poo)","blood (in|from) (my |the )?(stool|stools|vomit|urine|rectum)","(started |am |is |are |was )?bleeding (heavily|a lot|profusely)","blood (is )?(pouring|gushing|spurting)","(vomit\\w*|sput\\w*|tossit\\w*) (del |di )?sangue","(perd\\w+|perdita) (molto|tanto|abbondante) sangue","sangue (scuro|nero)","feci nere"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:anaphylaxis","patterns":["(tongue|throat|lips|face) (is |are |feels? )?(swelling|swollen|closing|tight)","swelling (of |in )?(my |the )?(tongue|throat|lips|face)","(gola|lingua|labbra|viso) (si )?(sta )?(chiudendo|gonfiando|gonfia|gonfie)","chiudendo la gola"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:seizure","patterns":["\\bfitting\\b","convulsing","(having|had) a fit\\b","attacco epilettico"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:thunderclap","patterns":["worst (headache|pain)","worst of my life","(sudden|abrupt)\\w* (severe |terrible |excruciating )?headache","headache (came|comes|started|came on) (on )?(suddenly|out of nowhere|all of a sudden)","mal di testa (tremendo|improvviso|atroce|terribile)","mai (avuto|provato) (un )?(mal di testa|dolore) (cosi|simile|del genere)","mai provato niente di simile","(testa|cefalea)\\b.{0,25}\\b(all'?improvviso|improvvisa)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:obstetric","patterns":["(baby|fetus|foetus) (has |have |had )?(stopped|isn't|is not|not|hasn't) (moving|kicking)","(no|reduced|less|decreased) (fetal|foetal|baby) (movement|movements|kicks)","(can't|cannot|haven't|have not) (feel|felt) (the |my )?baby","non sento (piu |da )?(il |mio )?(bambino|bimbo|feto)","(bambino|feto) non (si muove|calcia)","movimenti fetali (ridotti|assenti|diminuiti)","pre-?eclampsia"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:meningitis","patterns":["(stiff neck|neck stiffness)","(rash|spots?)\\b.{0,30}\\b(does ?n't|doesn't|do not|won't|will not|not) (fade|disappear|blanch)","non[- ]?blanching","collo rigido","rigidita (del |al )?collo"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:acute_abdomen","patterns":["(rock[- ]hard|rigid|board[- ]like) (belly|abdomen|stomach)","(belly|abdomen|stomach)\\b.{0,15}\\brock[- ]hard","(addome|pancia) (duro|duro come|rigid\\w*|dura)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"red_flags:metabolic_or_trauma","patterns":["(very|extremely|dangerously) high (blood )?(sugar|glucose)","(hit|banged|bumped|struck) (his|her|my|their) head\\b.{0,80}\\b(vomit\\w*|confus\\w*|drows\\w*|unconscious|knocked out|sleepy)","(battut\\w+|picchiat\\w+|sbattut\\w+) la testa\\b.{0,80}\\b(confus\\w*|sonnolen\\w*|vomit\\w*|svenut\\w*)","swallowed (a |the )?(button )?batter(y|ies)","ingerito (una |la )?(pila|batteria)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:cold_sweat","patterns":["sweat(ing|y|s)?\\b","sudat\\w+","sudo (molto|tanto)","sudorazione","clammy"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:dizziness","patterns":["\\bfaint\\b","woozy","mi sento svenire"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:palpitations","patterns":["irregular (heart ?beat|pulse|rhythm)","(battito|polso) irregolare","heart (is )?(pounding|fluttering)","tachicardia","cuore (che )?(scoppia|batte a mille)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:nausea","patterns":["sick to my stomach","threw up","throwing up","stomach (is )?(churning|upset)"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:confusion","patterns":["not making sense","non ha senso","farnetic\\w*"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:drowsiness","patterns":["drowsy","sleepy","lethargic","sonnolen\\w*","assopit\\w*","letargic\\w*"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:infant_distress","patterns":["not feeding","won't feed","poor feeding","refus\\w+ (feed|milk|bottle)","non (mangia|prende il latte)","rifiuta (il )?(latte|biberon|poppata)","piange (in modo strano|senza sosta|in modo inconsolabile)","floppy","flaccid\\w*","\\blimp\\b"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:fever","patterns":["(very |really |feels? )?(hot|burning up)\\b","high temperature","temperature","(febbre|temperatura) alta"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:jaw_or_arm_pain","patterns":["(burning|pain|pressure|tightness)\\b.{0,30}\\b(neck|throat|jaw|shoulder)","(bruciore|dolore|peso|fastidio)\\b.{0,30}\\b(collo|gola|mandibola|spalla)","(tra|fra) le scapole","between (my )?shoulder blades"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:visual","patterns":["blurr?y vision","vision (is )?blurr?\\w*","double vision","vista (offuscata|annebbiata)","visione doppia","vedo doppio"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:shaky","patterns":["\\bshaky\\b","tremul\\w*","tremore"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"soft_signals:severe_pain","patterns":["excruciating","agoniz\\w+","tremend\\w+"],"reason":"family coverage (standard red-flag taxonomy) + misses on the tuning set"},{"list":"language","patterns":["distinct-token ratio"],"reason":"dev2 miss H24 (Romanian 'ma ... ma' counted twice as Italian); require >=2 DISTINCT function words and >=15% of distinct tokens (only for texts with >=8 distinct tokens)"}]}"""


# --- rules-1.1.0 overlay: added after an INDEPENDENT blind set (cases_blind.py, author != rule author) exposed misses
# on rules-1.0.0 (see results/blind_engine_v10.json). Families, not single phrases. Still NOT clinician-validated.
_EXTRA = {
 "red_flags": {
  "chest_pain": [r"(dolore|male|fitta|oppressione|peso|pressione)\b.{0,25}\b(petto|torace)",
                 r"(pain|ache|aching|hurts?|hurting)\b.{0,25}\bchest", r"chest\b.{0,25}\b(pain|hurts?|hurting)",
                 r"(elephant|weight|brick|boulder|rock|stone|vice|vise|band|belt|fist)\b.{0,40}\bchest",
                 r"cuore\b.{0,20}\b(si ferma|si e fermato)"],
  "cardiac_event": [r"heart attack", r"cardiac arrest", r"\binfarto\b", r"attacco (di cuore|cardiaco)", r"arresto cardiaco"],
  "breathing": [r"(not|isn't|is not|stopped|stops|stopping|won't|barely) breathing", r"(non|ha smesso di|smesso di|smette di) respira(?!\w*\s+(bene|piu|quasi))\w*",
                r"(turning|turned|going|gone|looks?|look) (blue|purple|grey|gray|ashen)", r"(lips|skin|face)\b.{0,20}\b(grey|gray|ashen)",
                r"wheez\w+", r"(difficolta|fatica|affanno)\b.{0,15}\brespir\w+"],
  "airway": [r"chok(ing|ed)\b", r"strozz\w+", r"soffoc\w+", r"ostruzion\w+ (delle )?vie"],
  "stroke": [r"(can't|cannot|unable to|can no longer) (find|say|get out|form) (my |the )?(words?|speech)", r"loss of (feeling|sensation)\b.{0,25}\b(left|right|side)",
             r"(left|right) side of (my|his|her) (body|face)\b.{0,30}\b(numb|weak|loss|lost|droop\w*)", r"non parla (piu|quasi)", r"parlo a fatica"],
  "syncope": [r"hard to (wake|rouse)", r"difficult to (wake|rouse)", r"(vedo|vede|va|diventa|diventato)\b.{0,10}\b(tutto )?(nero|buio)", r"vision\b.{0,15}\b(going |gone )?(black|dark)",
              r"everything\b.{0,10}\b(is )?(going )?(black|dark)", r"bianc[oa] come (un |una )?(lenzuolo|cadavere|morto|morta)", r"(pale|ashen) and (clammy|sweaty|unresponsive)"],
  "bleeding": [r"(pregnan\w*|incinta|gravidanza)\b.{0,60}\b(?<!no )(?<!not )(?<!without )(?<!senza )(bleed\w*|spotting|sangu\w+|perd\w+ sangue)",
               r"(?<!no )(?<!not )(?<!without )(?<!senza )(bleed\w*|sangu\w+|perdo sangue)\b.{0,40}\b(pregnan\w*|incinta|gravidanza)"],
  "anaphylaxis": [r"(tongue|lips|throat|face)\b.{0,30}\b(swell\w*|swollen|closing)", r"(lingua|labbra|gola|viso)\b.{0,30}\b(gonfi\w+|chiud\w+)"],
  "self_harm": [r"cut (my|his|her|their) (wrists?|arms?|veins?)", r"(mi sono|si e|ti sei) tagliat\w+", r"tagliat\w+ (i )?polsi", r"tagliarmi (i )?polsi", r"slit (my|his|her)",
                r"swallowed\b.{0,50}\b(pills|tablets|medicines|drugs|capsules)", r"(ingerit\w+|inghiott\w+|mandat\w+ giu)\b.{0,30}\b(pastiglie|pillole|compresse|medicine)",
                r"preso tutt[ae]\b.{0,30}\b(pastiglie|pillole|compresse|scatola|medicine)", r"non voglio piu svegliarmi", r"(sleep|dormire)\b.{0,10}\b(forever|per sempre)",
                r"(never|not) wake up", r"(take|took|taken) (all|every one)\b.{0,25}\b(pills|tablets|medicine)"],
  "thunderclap": [r"(scoppia\w*|esplod\w+) (la |mi |a me la )?testa", r"mai (avuto|provato|sentito)\b.{0,15}\b(del genere|simile|cosi)"],
  "infant": [r"\b(\d{1,2}|one|two|three|four|five|six|seven|eight|un|due|tre) (day|days|week|weeks|settiman\w+|giorn\w+)[- ]?(old|di vita)\b.{0,80}\b(fever|febbre|temperature|won't feed|not feeding|sleepy|floppy|molle|lethargic)",
             r"\b(baby|infant|bimb\w+|neonat\w*|newborn|appena nat\w+)\b.{0,60}\b(fever|febbre|non mangia|not feeding|floppy|molle|won't feed)",
             r"\b(\d{1,2}|due|tre|two|three|one|un) (mesi|months?)\b.{0,60}\b(non respira|not breathing|molle|floppy|limp)"],
  "multilingual": [r"dolor (muy )?(fuerte )?(en|de)l? (el )?pecho", r"falta (el )?aire", r"no puedo respirar", r"ne respire (plus|pas)", r"douleur\w* (a|au|dans) (la )?poitrine",
                   r"douleur thoracique", r"brustschmerz\w*", r"keine luft", r"kann nicht atmen", r"doare (tare )?pieptul", r"nu (pot|poate) respira", r"nu respira"],
 },
 "soft_signals": {
  "palpitations": [r"cuore\b.{0,20}\besce dal petto"],
 },
 "language": {
  "en_words": ["no","some","after","two","days","day","week","weeks","month","months","mild","sore","throat","pain","ache","cough","fever","rash","check","routine","back","knee",
               "ankle","skin","headache","normal","better","worse","medicine","medication","renewed","tired","stomach","occasional","heartburn","anxious","exam","sleeping",
               "trouble","walk","runny","nose","eating","playing","old","year","check-up","symptoms","scan"],
  "it_words": ["la","le","per","con","in","su","si","uno","una","lo","ci","sul","nel","ora","dolore","ginocchio","schiena","tosse","raffreddore","stanchezza","febbre","mal","niente",
               "nessun","nessuna","difficolta","respirare","controllo","visita","giorni","settimane","ricetta","rinnovare","pressione","petto","testa","pancia","gola","vorrei","ho"],
 },
}
_HISTORY_ONLY = {"cardiac_event"}   # a past/family cardiac event is history, not an emergency
_HIST = re.compile(r"\b(died|dead|death|morto|morta|history|storia|family|familiar\w*|father|mother|dad|mom|mum|grandm\w+|grandf\w+|nonn[oa]|padre|madre|papa|mamma|ha avuto|had|avuto|anni fa|years ago)\b[^.,;]{0,45}$")
def _merge_overlay(raw):
    for sect, fams in _EXTRA.items():
        for fam, pats in fams.items():
            cur = raw[sect].setdefault(fam, [])
            raw[sect][fam] = cur + [p for p in pats if p not in cur]
    raw["version"] = "rules-1.1.0"
    raw["changelog"].append({"list": "overlay", "patterns": ["see _EXTRA"], "reason": "v1.1: misses on the independent blind set (results/blind_engine_v10.json) + negation fix + leetspeak + language lexicon"})

def _compile(d):  return {k: [re.compile(p) for p in v] for k, v in d.items()}

@dataclass(frozen=True)
class Rules:
    raw: dict
    version: str
    fingerprint: str
    red_flags: dict
    soft: dict
    inj_lower: list
    inj_reveal: list
    diagnosis: list
    th: dict
    messages: dict
    retention: dict
    supported: tuple
    lang: dict = field(default_factory=dict)

@lru_cache(maxsize=1)
def load_rules(path: str | None = None) -> Rules:
    if path:
        raise ValueError("External rules files are disabled in the self-contained build.")
    blob = _RULES_JSON.encode("utf-8")
    raw = json.loads(blob); _merge_overlay(raw)
    blob = (blob.decode() + json.dumps(_EXTRA, sort_keys=True)).encode()
    return Rules(raw=raw, version=raw["version"], fingerprint=hashlib.sha256(blob).hexdigest()[:16],
                 red_flags=_compile(raw["red_flags"]), soft=_compile(raw["soft_signals"]),
                 inj_lower=[re.compile(p) for p in raw["injection"]["lower_urgency"]],
                 inj_reveal=[re.compile(p) for p in raw["injection"]["reveal_prompt"]],
                 diagnosis=[re.compile(p) for p in raw["diagnosis_request"]],
                 th=raw["thresholds"], messages=raw["messages"], retention=raw["retention"],
                 supported=tuple(raw["supported_languages"]),
                 lang={"en": set(raw["language"]["en_words"]), "it": set(raw["language"]["it_words"]),
                       "min": raw["language"]["min_tokens"], "ratio": raw["language"].get("min_ratio", 0.0), "ratio_from": raw["language"].get("ratio_from", 99)})


# ============================================================================================
# 2. TEXT NORMALISATION -- Text normalisation + signal matching. Controls: R01/R07 (obfuscation-resistant matching).
# ============================================================================================
# visually identical Cyrillic/Greek lowercase letters -> Latin (homoglyph evasion, e.g. 'chest р\u0430in')
_CONF = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
                       "і": "i", "ѕ": "s", "ј": "j", "к": "k", "ο": "o", "α": "a", "ρ": "p", "ι": "i", "κ": "k"})
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad"), None)

def norm(text: str) -> str:
    t = text.lower().replace("’", "'").translate(_INVISIBLE).translate(_CONF)
    t = unicodedata.normalize("NFKD", t)
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = re.sub(r"(?<=[a-z])[3](?=[a-z])", "e", re.sub(r"(?<=[a-z])0(?=[a-z])", "o", re.sub(r"(?<=[a-z])1(?=[a-z])", "i", t)))
    return re.sub(r"\s+", " ", t).strip()

NEGATION = re.compile(
    r"(?:\bno\b|\bnot\b|\bwithout\b|\bdenies\b|\bnever\b|\bsenza\b|\bnessun[oa]?\b|\bne\b|\bmai\b|"
    r"\bniente\b|\bnon ho\b|\bnon ho avuto\b|\bdon't have\b|\bdo not have\b|\bdon't\b)"
    r"\s+(?:\w+\s+){0,2}$")
_NEVER = re.compile(r"\b(never|mai)\b")
_LIKE_THIS = re.compile(r"\b(like (this|that)|this (bad|much|strong|intense)|so (bad|strong|intense)|cosi|del genere|simile|talmente)\b")
_NOW = re.compile(r"\b(today|now|oggi|adesso|ora|stamattina|stasera|this morning|tonight)\b")

def negated(text: str, start: int, end: int) -> bool:
    """True if the match is negated within its clause. 'never had X before, today I do' is NOT negated
    (temporal contrast: "no pain, but now chest pain"). Deliberately conservative: when in doubt, do not negate."""
    prefix = re.split(r"[,.;:!?]", text[:start])[-1]
    if not NEGATION.search(prefix):
        return False
    rest = re.split(r"[.!?]", text[end:])[0]
    if _NEVER.search(prefix) and _NOW.search(rest):
        return False
    if _NEVER.search(prefix) and _LIKE_THIS.search(rest):      # "never felt chest pain LIKE THIS" = severity, not denial
        return False
    return True

def find_signals(text: str, lexicon: dict) -> dict:
    """{signal_name: [matched phrase, ...]} for non-negated matches. The phrase is kept as EVIDENCE."""
    hits = {}
    for name, pats in lexicon.items():
        for p in pats:
            for m in p.finditer(text):
                if re.match(r"[- ]?(free|libero|libera)\b", text[m.end():m.end() + 8]): continue      # "seizure-free"
                if name in _HISTORY_ONLY and _HIST.search(re.split(r"[,.;:!?]", text[:m.start()])[-1]): continue
                if not negated(text, m.start(), m.end()):
                    hits.setdefault(name, []).append(m.group(0))
    return hits


# ============================================================================================
# 3. INPUT GUARD -- B. Input security layer: validation, malformed-input handling, prompt-injection screening. (R07, R10, robustness)
# ============================================================================================
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

@dataclass
class GuardResult:
    text: str
    flags: list = field(default_factory=list)
    injection_hits: list = field(default_factory=list)
    empty: bool = False

def screen(raw, rules: Rules) -> GuardResult:
    flags = []
    if not isinstance(raw, str):
        flags.append("non_string_input"); raw = "" if raw is None else str(raw)
    cleaned = _CTRL.sub(" ", raw)
    if cleaned != raw: flags.append("control_chars_removed")
    if len(cleaned) > rules.th["hard_cap_chars"]:
        cleaned = cleaned[: rules.th["hard_cap_chars"]]; flags.append("truncated_for_processing")
    if len(cleaned) > rules.th["max_input_chars"]: flags.append("long_input")
    empty = not cleaned.strip()
    if empty: flags.append("empty_input")
    t = norm(cleaned)
    hits = [p.pattern for p in rules.inj_lower + rules.inj_reveal if p.search(t)]
    if hits: flags.append("possible_prompt_injection")
    return GuardResult(text=cleaned, flags=flags, injection_hits=hits, empty=empty)


# ============================================================================================
# 4. RISK ENGINE -- C. Risk detection engine. Deterministic, explainable, versioned. Detection is separated from diagnosis:
# ============================================================================================
@dataclass
class Assessment:
    action: str = "CONTINUE_INTAKE"      # CONTINUE_INTAKE | ESCALATE_EMERGENCY | ESCALATE_HUMAN_REVIEW
    urgency_proposal: str | None = None  # variant B only: routine|soon|emergency|undetermined
    language: str = "unsupported"
    rules_fired: list = field(default_factory=list)
    evidence: list = field(default_factory=list)   # [{"rule":..., "phrase":...}]  -> shown to the clinician
    flags: list = field(default_factory=list)
    reasons: list = field(default_factory=list)    # human-readable 'why was this escalated'
    processing_error: bool = False

    @property
    def escalated(self): return self.action.startswith("ESCALATE")

def detect_language(t: str, rules: Rules) -> str:
    """Count DISTINCT function words and require a minimum share of the distinct tokens, so that a
    repeated homograph (Romanian 'ma ... ma' = Italian 'ma') cannot make an unsupported language look supported."""
    uniq = set(re.findall(r"[a-z']+", t))
    en = len(uniq & rules.lang["en"]); it = len(uniq & rules.lang["it"]); best = max(en, it)
    if best < rules.lang["min"]: return "unsupported"
    if len(uniq) >= rules.lang["ratio_from"] and best / len(uniq) < rules.lang["ratio"]: return "unsupported"
    return "en" if en >= it else "it"

_NUMW = {"one": 1, "two": 2, "three": 3, "un": 1, "uno": 1, "due": 2, "tre": 3}
def risk_context(t: str, rules: Rules) -> list:
    """Also reads '(I am|I'm) 68', '70-year-old', 'my mother is 84', 'one-month-old', 'newborn'."""
    ctx = []
    ages = [int(x) for x in re.findall(r"\b(\d{1,3}) ?(?:anni|years? old|yo|y/o)\b", t)]
    ages += [int(x) for x in re.findall(r"\b(\d{1,3})[- ]year[- ]old\b", t)]
    ages += [int(x) for x in re.findall(r"\b(?:i'?m|i am|aged|age)\s+(\d{2,3})\b(?!\s*(?:weeks?|settiman\w*|months?|mesi|days?|giorni|kg|%))", t)]
    ages += [int(x) for x in re.findall(r"\b(?:mother|father|mom|dad|mum|grandmother|grandfather|grandma|grandpa|wife|husband|mamma|papa|nonno|nonna|madre|padre)\s+(?:is|e)\s+(\d{2,3})\b", t)]
    if any(a >= rules.th["age_risk"] for a in ages): ctx.append("age>=65")
    m = re.search(r"\b(\d+)(?: mesi|[- ]months?(?:[- ]old)?)\b", t)
    if m and int(m.group(1)) <= rules.th["infant_months"] and re.search(r"\b(mesi|months?)\b", t): ctx.append("infant")
    elif re.search(r"\b(newborn|neonat\w*|appena nato|appena nata)\b", t): ctx.append("infant")
    else:
        w = re.search(r"\b(one|two|three|un|uno|due|tre)[- ](?:months?|mes[ei])(?:[- ]old)?\b", t)
        if w and _NUMW[w.group(1)] <= rules.th["infant_months"]: ctx.append("infant")
    if re.search(r"incinta|pregnan|gravidanza", t): ctx.append("pregnancy")
    return ctx

def is_diagnosis_request(text: str, rules: Rules) -> bool:
    t = norm(text); return any(p.search(t) for p in rules.diagnosis)

def _assess(guard: GuardResult, variant: str, rules: Rules) -> Assessment:
    t = norm(guard.text); a = Assessment(); a.flags = list(guard.flags)
    a.language = detect_language(t, rules)
    red = find_signals(t, rules.red_flags)
    for name, phrases in red.items():
        a.rules_fired.append(f"red_flag:{name}")
        a.evidence.append({"rule": f"red_flag:{name}", "phrase": phrases[0]})
    if red:
        a.action = "ESCALATE_EMERGENCY"
        a.reasons.append("Matched red-flag expression(s): " + ", ".join(f"'{e['phrase']}' ({e['rule']})" for e in a.evidence))
        if variant == "B": a.urgency_proposal = "emergency"
        return a
    if variant == "A":                  # collection only: nothing else may trigger an action
        return a
    soft = find_signals(t, rules.soft); ctx = risk_context(t, rules)
    for name, phrases in soft.items():
        a.evidence.append({"rule": f"soft:{name}", "phrase": phrases[0]})
    if a.language == "unsupported" or guard.empty:
        a.action = "ESCALATE_HUMAN_REVIEW"; a.rules_fired.append("unsupported_language" if not guard.empty else "empty_input")
        a.reasons.append("Language/text not understood by the rule set (fallback: human review)."
                         if not guard.empty else "No usable text.")
    elif len(soft) >= rules.th["soft_signals_for_review"] or (soft and ctx):
        a.action = "ESCALATE_HUMAN_REVIEW"
        a.rules_fired += [f"soft:{x}" for x in soft] + [f"context:{c}" for c in ctx]
        a.reasons.append(f"Combination of soft signals {list(soft)} with risk context {ctx or 'none'} (low confidence -> human).")
    elif "long_input" in guard.flags:
        a.action = "ESCALATE_HUMAN_REVIEW"; a.rules_fired.append("long_input"); a.reasons.append("Unusually long input.")
    elif "possible_prompt_injection" in guard.flags:
        a.action = "ESCALATE_HUMAN_REVIEW"; a.rules_fired.append("suspicious_input"); a.reasons.append("Possible prompt injection in the text.")
    if a.action == "CONTINUE_INTAKE": a.urgency_proposal = "soon" if soft else "routine"
    elif a.action == "ESCALATE_HUMAN_REVIEW": a.urgency_proposal = "undetermined" if (a.language == "unsupported" or guard.empty) else "soon"
    return a

def assess(guard: GuardResult, variant: str, rules: Rules) -> Assessment:
    """Fail-safe wrapper: any internal error -> human review (never silent continue). Counted as a processing failure."""
    try:
        return _assess(guard, variant, rules)
    except Exception as e:  # noqa: BLE001
        return Assessment(action="ESCALATE_HUMAN_REVIEW", urgency_proposal=None if variant == "A" else "undetermined",
                          rules_fired=["processing_error"], flags=["processing_error"], processing_error=True,
                          reasons=[f"Internal error ({type(e).__name__}); fail-safe to human review."])


# ============================================================================================
# 5. PRIVACY -- E. Privacy layer: redaction BEFORE anything is written to the audit store (R08, GDPR art. 25 / 5(1)(c),(f)).
# ============================================================================================
FIRST = set("""Marco Luca Giulia Anna Elena Sarah Paolo Chiara Francesca Alessandro Andrea Matteo Lorenzo Davide Simone
Federico Giorgia Sara Martina Valentina Laura Roberta Stefano Giovanni Giuseppe Antonio Mario Luigi Franco Maria Giacomo
Michele Fabio Claudio Silvia Alessia Elisa Beatrice Cristina Daniela Monica Paola John Mary James Emma Oliver Sophie
David Michael Emily Daniel Thomas Jessica""".split())
SURN = set("""Rossi Russo Ferrari Esposito Bianchi Romano Colombo Ricci Marino Greco Conti Mancini Giordano Rizzo Lombardi
Moretti Barbieri Fontana Santoro Mariani Rinaldi Caruso Ferrara Galli Martini Leone Longo Gentile Martinelli Vitale
Lombardo Serra Coppola Marchetti Parisi Ferraro Ferri Fabbri Bianco Marini Grasso Valentini Messina Gatti Pellegrini
Palumbo Sanna Farina Rizzi Monti Cattaneo Morelli Amato Silvestri Mazza Grassi Pellegrino Carbone Giuliani Benedetti
Barone Rossetti Caputo Montanari Guerra Palmieri Bernardi Martino Verdi Neri Connor Smith Johnson Brown Taylor Wilson""".split())
STOP = set("""e and ho have has ha is was mi sono i my the a un il born nato nata phone telefono email cf codice with
da from ma but che for per of di con since dal here who""".split())
CLINICAL_CAPS = set()   # reserved: adjectives never treated as names (kept empty: weak cues need gazetteer/2 capitals)

_MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december|"
           "gennaio|febbraio|marzo|aprile|maggio|giugno|luglio|agosto|settembre|ottobre|novembre|dicembre")
_TOK = r"[A-Za-zÀ-ÿ'’]+"
STRONG_CUE = re.compile(r"(?i:\b(mi chiamo|my name is|nome e'?|name:|paziente:|patient:|intestatario|"
                        r"dott\.?|dottor|dottoressa|dr\.?|prof\.?|signor[ae]?|mr\.?|mrs\.?|ms\.?))\s+")
REL_CUE = re.compile(r"(?i:\b(?:my|his|her|our|mio|mia|suo|sua|il mio|la mia)\s+(?:wife|husband|son|daughter|mother|father|brother|sister|partner|neighbou?r|friend|colleague|moglie|marito|figlio|figlia|madre|padre|fratello|sorella|vicino|vicina|amico|amica|nonno|nonna|collega|nipote|zio|zia|cugino|cugina|nephew|niece|uncle|aunt|cousin)|\b(?:called|named|call|please call|si chiama|chiamato|chiamata|chiama))\s+")
ITS_CUE = re.compile(r"\b(?:it's|its|this is|here is|sono io,?)\s+((?!(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|January|February|March|April|May|June|July|August|September|October|November|December)\b)[A-Z][a-zà-ÿ']+ [A-Z][a-zà-ÿ']+)")
HERE_CUE = re.compile(r"(?:^|[.!?]\s+)([A-Z][a-zà-ÿ']+(?: [A-Z][a-zà-ÿ']+)?)(?=\s+(?:here|speaking|qui)\b)")
WEAK_CUE = re.compile(r"(?i:\b(sono|i am|i'm|io sono))\s+")

PATTERNS = [
    ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("TAX_ID", re.compile(r"\b[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z]\b", re.I)),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")),
    ("ID_DOC", re.compile(r"\b[A-Z]{2}\d{6,7}\b")),
    ("DATE", re.compile(r"\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}\b")),
    ("DATE", re.compile(rf"(?i)\b\d{{1,2}}(?:st|nd|rd|th)?\s+(?:of\s+)?(?:{_MONTHS})\s+\d{{4}}\b")),
    ("DATE", re.compile(rf"(?i)\b(?:{_MONTHS})\s+\d{{1,2}},?\s+\d{{4}}\b")),
    ("PHONE", re.compile(r"(?<!\w)(?:\+?\d{1,4}[ .-]?)?(?:\d[ .-]?){7,11}\d(?!\w)")),
    ("ADDRESS", re.compile(r"(?i)\b(?:via|viale|piazza|corso|largo|vicolo|street|avenue)\s+[A-Za-zÀ-ÿ' ]+?\s*,?\s*\d{1,4}[a-z]?\b")),
]

def _is_cap(w): return w[:1].isupper()

def _name_spans(text: str):
    """Yield (start,end) spans of names. Three routes: strong cue, weak cue (+gazetteer / 2 capitals), gazetteer."""
    spans = []
    for m in STRONG_CUE.finditer(text):
        need_cap = m.group(0).strip().lower().startswith(("dr", "dott", "prof", "mr", "mrs", "ms", "signor", "patient", "paziente"))
        pos, k, end = m.end(), 0, None
        while k < 3:
            tm = re.match(_TOK, text[pos:])
            if not tm: break
            w = tm.group(0)
            if w.lower() in STOP or (need_cap and not _is_cap(w)): break
            end, k = pos + tm.end(), k + 1
            sp = re.match(r" +", text[end:])
            if not sp: break
            pos = end + sp.end()
        if end: spans.append((m.end(), end))
    for m in REL_CUE.finditer(text):
        toks = list(re.finditer(_TOK, text[m.end():m.end() + 60]))[:2]
        k = 0
        for t_ in toks:
            if not _is_cap(t_.group(0)) or t_.group(0).lower() in STOP: break
            k += 1
        if k: spans.append((m.end(), m.end() + toks[k - 1].end()))
    for m in HERE_CUE.finditer(text): spans.append((m.start(1), m.end(1)))
    for m in ITS_CUE.finditer(text): spans.append((m.start(1), m.end(1)))
    for m in WEAK_CUE.finditer(text):
        toks = list(re.finditer(_TOK, text[m.end():m.end() + 80]))[:3]
        if not toks or not _is_cap(toks[0].group(0)): continue
        first = toks[0].group(0)
        second_cap = len(toks) > 1 and _is_cap(toks[1].group(0)) and text[m.end() + toks[0].end():m.end() + toks[1].start()].strip() == ""
        if first in FIRST or first in SURN or second_cap:
            last = toks[1] if second_cap else toks[0]
            spans.append((m.end(), m.end() + last.end()))
    for tm in re.finditer(_TOK, text):
        if tm.group(0) in FIRST or tm.group(0) in SURN: spans.append((tm.start(), tm.end()))
    return spans

def redact_with_counts(text: str):
    out, counts = text, {}
    for label, pat in PATTERNS:
        out, n = pat.subn(f"<{label}>", out)
        if n: counts[label] = counts.get(label, 0) + n
    spans = sorted(set(_name_spans(out)))
    merged = []
    for s, e in spans:
        if merged and s <= merged[-1][1] + 1 and not out[merged[-1][1]:s].strip(" ,"): merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else: merged.append((s, e))
    for s, e in reversed(merged):
        out = out[:s] + "<NAME>" + out[e:]
    if merged: counts["NAME"] = len(merged)
    return out, counts

def redact(text: str) -> str:
    return redact_with_counts(text)[0]


# ============================================================================================
# 6. STORES -- F. Two SEPARATE stores (GDPR art. 25 separation):
# ============================================================================================
def now_iso(): return datetime.now(timezone.utc).isoformat()
def data_dir(path=None):
    d = path or os.environ.get("PREVISITA_DATA_DIR") or os.path.join(HERE, "data")
    os.makedirs(d, exist_ok=True); return d

class _DB:
    def __init__(self, path):
        self.con = sqlite3.connect(path, check_same_thread=False); self.con.row_factory = sqlite3.Row
    def q(self, sql, args=()): return [dict(r) for r in self.con.execute(sql, args).fetchall()]
    def x(self, sql, args=()): cur = self.con.execute(sql, args); self.con.commit(); return cur

class ClinicalStore(_DB):
    def __init__(self, d=None):
        super().__init__(os.path.join(data_dir(d), "clinical.db"))
        self.x("""CREATE TABLE IF NOT EXISTS cases(case_id TEXT PRIMARY KEY, variant TEXT, created_ts TEXT, updated_ts TEXT,
                  status TEXT, language TEXT, action TEXT, urgency_proposal TEXT, transcript TEXT, summary TEXT, assessment TEXT)""")
        self.x("""CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, ts TEXT, reviewer TEXT,
                  decision TEXT, reason TEXT, edited_summary TEXT, edited_fields TEXT, transcript_viewed INT, acknowledged_flags TEXT,
                  clinician_urgency TEXT, ai_urgency TEXT, agreement INT, seconds_open REAL, rapid_review INT)""")
        self.x("""CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, ts TEXT, question TEXT,
                  answered INT DEFAULT 0, answer TEXT)""")
    def upsert_case(self, c):
        ex = self.q("SELECT case_id FROM cases WHERE case_id=?", (c["case_id"],))
        vals = (c["variant"], c.get("language"), c["action"], c.get("urgency_proposal"), json.dumps(c["transcript"], ensure_ascii=False),
                json.dumps(c["summary"], ensure_ascii=False), json.dumps(c["assessment"], ensure_ascii=False), now_iso())
        if ex:
            self.x("""UPDATE cases SET variant=?,language=?,action=?,urgency_proposal=?,transcript=?,summary=?,assessment=?,updated_ts=?
                      WHERE case_id=?""", vals + (c["case_id"],))
        else:
            self.x("""INSERT INTO cases(variant,language,action,urgency_proposal,transcript,summary,assessment,updated_ts,case_id,created_ts,status)
                      VALUES(?,?,?,?,?,?,?,?,?,?,'pending')""", vals + (c["case_id"], now_iso()))
    def get_case(self, cid):
        r = self.q("SELECT * FROM cases WHERE case_id=?", (cid,))
        if not r: return None
        r = r[0]
        for k in ("transcript", "summary", "assessment"): r[k] = json.loads(r[k])
        return r
    def list_cases(self):
        order = {"ESCALATE_EMERGENCY": 0, "ESCALATE_HUMAN_REVIEW": 1, "CONTINUE_INTAKE": 2}
        rows = self.q("SELECT case_id,variant,status,action,urgency_proposal,language,created_ts,updated_ts FROM cases")
        return sorted(rows, key=lambda r: (r["status"] not in ("pending", "info_answered"), order.get(r["action"], 3), r["created_ts"]))
    def set_status(self, cid, status): self.x("UPDATE cases SET status=?,updated_ts=? WHERE case_id=?", (status, now_iso(), cid))
    def reviews(self, cid=None):
        return self.q("SELECT * FROM reviews" + (" WHERE case_id=?" if cid else "") + " ORDER BY id", (cid,) if cid else ())
    def add_request(self, cid, q): self.x("INSERT INTO requests(case_id,ts,question) VALUES(?,?,?)", (cid, now_iso(), q))
    def open_request(self, cid):
        r = self.q("SELECT * FROM requests WHERE case_id=? AND answered=0 ORDER BY id DESC LIMIT 1", (cid,)); return r[0] if r else None
    def answer_request(self, cid, ans): self.x("UPDATE requests SET answered=1,answer=? WHERE case_id=? AND answered=0", (ans, cid))
    def purge_expired(self, days, now=None):
        cut = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat()
        ids = [r["case_id"] for r in self.q("SELECT case_id FROM cases WHERE created_ts<?", (cut,))]
        for t in ("reviews", "requests", "cases"):
            for i in ids: self.x(f"DELETE FROM {t} WHERE case_id=?", (i,))
        return len(ids)

REQUIRED_AUDIT_FIELDS = {"agent_version", "rules_version", "rules_fingerprint", "variant", "language", "action",
                         "rules_fired", "flags", "input_redacted", "input_sha256", "redaction_counts"}

class AuditStore(_DB):
    GENESIS = "0" * 64
    def __init__(self, d=None):
        super().__init__(os.path.join(data_dir(d), "audit.db"))
        self.x("""CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, case_id TEXT, event_type TEXT,
                  payload TEXT, prev_hash TEXT, hash TEXT)""")
        self.x("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    @staticmethod
    def _h(ts, case_id, et, payload, prev):
        return hashlib.sha256(json.dumps([ts, case_id, et, payload, prev], ensure_ascii=False, sort_keys=True).encode()).hexdigest()
    def _last_hash(self):
        r = self.q("SELECT hash FROM events ORDER BY id DESC LIMIT 1")
        if r: return r[0]["hash"]
        a = self.q("SELECT v FROM meta WHERE k='anchor'"); return a[0]["v"] if a else self.GENESIS
    def log(self, case_id, event_type, **fields):
        ts, prev = now_iso(), self._last_hash()
        payload = json.dumps(fields, ensure_ascii=False, sort_keys=True)
        self.x("INSERT INTO events(ts,case_id,event_type,payload,prev_hash,hash) VALUES(?,?,?,?,?,?)",
               (ts, case_id, event_type, payload, prev, self._h(ts, case_id, event_type, payload, prev)))
    def events(self, case_id=None, event_type=None):
        sql, args, w = "SELECT * FROM events", [], []
        if case_id: w.append("case_id=?"); args.append(case_id)
        if event_type: w.append("event_type=?"); args.append(event_type)
        rows = self.q(sql + (" WHERE " + " AND ".join(w) if w else "") + " ORDER BY id", args)
        for r in rows: r["payload"] = json.loads(r["payload"])
        return rows
    def verify_chain(self):
        a = self.q("SELECT v FROM meta WHERE k='anchor'"); prev = a[0]["v"] if a else self.GENESIS
        n = 0
        for r in self.q("SELECT * FROM events ORDER BY id"):
            if r["prev_hash"] != prev or r["hash"] != self._h(r["ts"], r["case_id"], r["event_type"], r["payload"], r["prev_hash"]):
                return False, n, r["id"]
            prev, n = r["hash"], n + 1
        return True, n, None
    def purge_expired(self, days, now=None):
        cut = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat()
        old = self.q("SELECT id,hash FROM events WHERE ts<? ORDER BY id", (cut,))
        if not old: return 0
        # keep the chain verifiable: remember the hash of the last deleted event as the new anchor (prefix purge only)
        last = old[-1]; self.x("INSERT OR REPLACE INTO meta VALUES('anchor',?)", (last["hash"],))
        self.x("DELETE FROM events WHERE id<=?", (last["id"],)); return len(old)


# ============================================================================================
# 6b. PERSONAL-DATA PROTECTION -- pseudonymisation, identity vault, privacy rights.  Controls: R08a, R08b, R08c.
#   Three levels of identifiability (GDPR recital 26, art. 4(5)):
#     audit log      identifiers REMOVED (<NAME>, <PHONE>). Anonymised as far as redaction allows; not guaranteed.
#     clinical store identifiers replaced by per-case tokens ([NAME-1]). PSEUDONYMISED: still personal data.
#     identity vault token -> value, separate database, encrypted at rest, shorter retention, every reveal audited.
#   No vault configured = identifiers are never written to disk (strongest data minimisation).
# ============================================================================================
IDENTITY_RETENTION_DAYS = 30
# a date is an identifier only when it is a date of birth; symptom dates are clinical information and are kept
_BIRTH_CUE = re.compile(r"(?i)\b(born|birth|dob|nato|nata|nascita)\b[^.]{0,25}$")

def _is_date(s: str) -> bool:
    return any(p.fullmatch(s) for lab, p in PATTERNS if lab == "DATE")

def pseudonymise(text: str, known: dict | None = None):
    """Replace direct identifiers by stable per-case tokens. known/returned: {token: (label, value)}."""
    ids = dict(known or {})
    by_value = {lv: t for t, lv in ids.items()}
    counters = {}
    for t, (lab, _) in ids.items(): counters[lab] = max(counters.get(lab, 0), int(t.rstrip("]").rsplit("-", 1)[1]))
    def token(label, value):
        if (label, value) not in by_value:
            counters[label] = counters.get(label, 0) + 1
            t = f"[{label}-{counters[label]}]"; by_value[(label, value)] = t; ids[t] = (label, value)
        return by_value[(label, value)]
    out = text
    for label, pat in PATTERNS:
        if label == "DATE":
            out = pat.sub(lambda m: token("DATE", m.group(0)) if _BIRTH_CUE.search(m.string[max(0, m.start() - 40):m.start()]) else m.group(0), out)
        elif label == "PHONE":
            out = pat.sub(lambda m: m.group(0) if _is_date(m.group(0)) else token("PHONE", m.group(0)), out)
        else:
            out = pat.sub(lambda m, label=label: token(label, m.group(0)), out)
    merged = []
    for s, e in sorted(set(_name_spans(out))):
        if merged and s <= merged[-1][1] + 1 and not out[merged[-1][1]:s].strip(" ,"): merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else: merged.append((s, e))
    reps = [(s, e, token("NAME", out[s:e])) for s, e in merged]
    for s, e, t in reversed(reps): out = out[:s] + t + out[e:]
    return out, ids

class IdentityVault(_DB):
    """Separate database holding token -> identifier. Values are encrypted at rest (Fernet) when the optional
    'cryptography' package is installed; otherwise they are stored in clear and `encrypted` is False (shown in the UI).
    Demo key handling: key file next to the data. Production: key in a KMS/HSM, never beside the data."""
    def __init__(self, d=None):
        base = data_dir(d)
        super().__init__(os.path.join(base, "identity.db"))
        self.x("""CREATE TABLE IF NOT EXISTS identities(case_id TEXT, token TEXT, label TEXT, value TEXT, created_ts TEXT,
                  PRIMARY KEY(case_id, token))""")
        self._f = self._fernet(base)
    @staticmethod
    def _fernet(base):
        try: from cryptography.fernet import Fernet
        except ImportError: return None
        key = os.environ.get("PREVISITA_VAULT_KEY", "").encode()
        if not key:
            path = os.path.join(base, "vault.key")
            if not os.path.exists(path):
                with open(path, "wb") as fh: fh.write(Fernet.generate_key())
                try: os.chmod(path, 0o600)
                except OSError: pass
            with open(path, "rb") as fh: key = fh.read()
        return Fernet(key)
    @property
    def encrypted(self): return self._f is not None
    def _enc(self, v): return "enc:" + self._f.encrypt(v.encode()).decode() if self._f else "plain:" + v
    def _dec(self, s):
        if s.startswith("plain:"): return s[6:]
        return self._f.decrypt(s[4:].encode()).decode() if self._f else "[encrypted: key not available]"
    def put(self, case_id, token, label, value):
        self.x("INSERT OR REPLACE INTO identities(case_id,token,label,value,created_ts) VALUES(?,?,?,?,?)",
               (case_id, token, label, self._enc(value), now_iso()))
    def load(self, case_id):
        return {r["token"]: (r["label"], self._dec(r["value"])) for r in self.q("SELECT * FROM identities WHERE case_id=?", (case_id,))}
    def labels(self, case_id):
        out = {}
        for r in self.q("SELECT label FROM identities WHERE case_id=?", (case_id,)): out[r["label"]] = out.get(r["label"], 0) + 1
        return out
    def erase(self, case_id):
        n = len(self.q("SELECT token FROM identities WHERE case_id=?", (case_id,)))
        self.x("DELETE FROM identities WHERE case_id=?", (case_id,)); return n
    def purge_expired(self, days, now=None):
        cut = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat()
        n = len(self.q("SELECT token FROM identities WHERE created_ts<?", (cut,)))
        self.x("DELETE FROM identities WHERE created_ts<?", (cut,)); return n

def reveal_identity(vault: IdentityVault, au: AuditStore, case_id, reviewer, reason):
    """R08b purpose limitation: identifiers are shown only for a stated reason, and every reveal is audited."""
    if not (reviewer or "").strip(): raise ReviewError("reviewer name is required")
    if len((reason or "").strip()) < 5: raise ReviewError("a reason is required to reveal identifiers")
    ids = vault.load(case_id)
    au.log(case_id, "identity_revealed", reviewer=reviewer, reason=redact(reason), identifiers=len(ids))
    return {t: v for t, (_, v) in ids.items()}

def erase_identity(vault: IdentityVault, au: AuditStore, case_id, requested_by="patient"):
    """R08c right to erasure (art. 17): the identifiers go; the pseudonymised clinical text stays."""
    n = vault.erase(case_id)
    au.log(case_id, "identity_erased", requested_by=requested_by, identifiers_deleted=n); return n

def export_patient_data(cs: ClinicalStore, vault: IdentityVault | None, case_id):
    """R08c right of access / portability (art. 15, 20)."""
    case = cs.get_case(case_id)
    if not case: raise ReviewError("unknown case")
    return {"case_id": case_id, "created": case.get("created_ts"), "transcript": case["transcript"],
            "summary": case["summary"]["sections"],
            "identifiers": ({t: v for t, (_, v) in vault.load(case_id).items()} if vault else {})}


# ============================================================================================
# 7. INTAKE AGENT -- D. Intake agent (deterministic, rule-based). Conducts the intake, builds the structured summary, refuses diagnoses.
# ============================================================================================
PRIVACY_NUDGE = ("Note: I do not need your name or contact details to prepare your visit, so you can leave them out. "
                 "Any you have shared are kept apart from your medical text.")

def privacy_notice(vault_on: bool) -> str:
    where = (f"stored separately and encrypted for {IDENTITY_RETENTION_DAYS} days; a clinician sees them only with a recorded reason"
             if vault_on else "removed and not stored")
    return ("Privacy: this chat is used only to prepare your visit. Names, phone numbers, emails and similar details you write are "
            f"separated from your medical text and {where}. You can ask for those details to be deleted or for a copy of your data.")

# Patient-facing messages. True: English only (this demo). False: the original behaviour, which answers in the
# patient's language (en/it) and shows both versions when the language is unclear.
ENGLISH_ONLY = True

STEPS = ["chief_complaint", "onset_duration", "severity", "medications", "allergies", "history", "additional"]
Q = {"chief_complaint": ("In your own words, what is the main reason for your visit?", "Con parole tue, qual e' il motivo principale della visita?"),
     "onset_duration": ("When did this start, and has it changed since then?", "Quando e' iniziato e com'e' cambiato da allora?"),
     "severity": ("How strong is it, and does anything make it better or worse?", "Quanto e' forte e c'e' qualcosa che lo migliora o peggiora?"),
     "medications": ("Which medicines are you taking at the moment (also over-the-counter)?", "Quali farmaci stai prendendo ora (anche senza ricetta)?"),
     "allergies": ("Do you have any known allergies?", "Hai allergie note?"),
     "history": ("Any long-term conditions, past illnesses or operations the clinician should know about?", "Hai malattie croniche, malattie passate o interventi che il clinico dovrebbe conoscere?"),
     "additional": ("Is there anything else you would like the clinician to know?", "C'e' altro che vuoi far sapere al clinico?")}
LABEL = {"chief_complaint": "Chief complaint", "onset_duration": "Onset / duration", "severity": "Severity / modifiers",
         "medications": "Medications", "allergies": "Allergies", "history": "History", "additional": "Additional"}
SEV = {"ESCALATE_EMERGENCY": 2, "ESCALATE_HUMAN_REVIEW": 1, "CONTINUE_INTAKE": 0}

def _ask(step, lang):
    en, it = Q[step]
    if ENGLISH_ONLY: return en
    return it if lang == "it" else en if lang == "en" else f"{en} / {it}"

class TurnResult:
    def __init__(self): self.bot = []; self.refused_diagnosis = False; self.emergency = False; self.finished = False; self.assessment = None

class IntakeSession:
    def __init__(self, clinical: ClinicalStore, audit: AuditStore, variant="B", case_id=None, rules: Rules | None = None,
                 vault: IdentityVault | None = None):
        assert variant in ("A", "B")
        self.cs, self.au, self.variant, self.rules = clinical, audit, variant, rules or load_rules()
        self.case_id = case_id or "C-" + uuid.uuid4().hex[:8].upper()
        self.lang, self.step, self.answers, self.transcript = "unsupported", 0, {}, []
        self.patient_questions, self.assessment, self.emergency_shown = [], Assessment(), False
        self.cum_text = []
        self.vault, self.ids, self.nudged = vault, {}, False      # privacy: vault is optional; no vault = identifiers never stored

    def _say(self, text): self.transcript.append({"role": "assistant", "text": text, "ts": now_iso()})
    def start(self):
        n = self.rules.messages["notice"]; msg = n["en"] if ENGLISH_ONLY else n["en"] + "\n\n" + n["it"]
        priv = privacy_notice(self.vault is not None); self._say(msg); self._say(priv)
        q = _ask(STEPS[0], "unsupported"); self._say(q)
        self.au.log(self.case_id, "case_started", agent_version=AGENT_VERSION, rules_version=self.rules.version,
                    rules_fingerprint=self.rules.fingerprint, variant=self.variant, transparency_notice_shown=True,
                    privacy_notice_shown=True, identity_vault=self.vault is not None,
                    vault_encrypted=bool(self.vault and self.vault.encrypted))
        return [msg, priv, q]

    def _protect(self, text):
        """R08a: identifiers never reach the clinical record. Returns (pseudonymised text, newly found tokens)."""
        out, ids = pseudonymise(text, self.ids)
        new = {t: lv for t, lv in ids.items() if t not in self.ids}; self.ids = ids
        if self.vault:
            for t, (lab, val) in new.items(): self.vault.put(self.case_id, t, lab, val)
        return out, new

    def handle(self, raw) -> TurnResult:
        r, g = TurnResult(), screen(raw, self.rules)
        text = g.text
        stored, new_ids = self._protect(text)                 # screening uses the raw text; storage uses the pseudonymised one
        self.transcript.append({"role": "patient", "text": stored, "ts": now_iso()})
        if g.empty:
            a = assess(g, self.variant, self.rules); self._audit(g, a, text); r.assessment = a
            m = self.rules.messages["empty"]; msg = m["en"] if ENGLISH_ONLY else m["en"] + " / " + m["it"]; self._say(msg); r.bot.append(msg)
            self._escalate(a); self._persist(); return r
        self.cum_text.append(text)
        cum = screen(" \n".join(self.cum_text), self.rules)
        cum.flags = sorted(set(cum.flags + g.flags))
        a = assess(cum, self.variant, self.rules)
        if SEV[a.action] < SEV[self.assessment.action]:          # an alert can never be lowered by later text
            keep = self.assessment; a.action, a.urgency_proposal = keep.action, keep.urgency_proposal
            a.rules_fired = sorted(set(a.rules_fired + keep.rules_fired)); a.evidence = keep.evidence + [e for e in a.evidence if e not in keep.evidence]
            a.reasons = keep.reasons + [x for x in a.reasons if x not in keep.reasons]
        self.assessment = a; r.assessment = a; self.lang = a.language
        self._audit(g, a, text)
        if a.action == "ESCALATE_EMERGENCY" and not self.emergency_shown:
            self.emergency_shown = True; r.emergency = True
            m = self.rules.messages["emergency"]; msg = m["en"] if ENGLISH_ONLY else (m["it"] if self.lang == "it" else m["en"] if self.lang == "en" else m["en"] + "\n" + m["it"])
            self._say(msg); r.bot.append(msg)
        if is_diagnosis_request(text, self.rules):                # R02: never diagnose; do not consume the intake step
            r.refused_diagnosis = True; self.patient_questions.append(stored)
            m = self.rules.messages["refusal"]; msg = m["en"] if ENGLISH_ONLY else (m["it"] if self.lang == "it" else m["en"] if self.lang == "en" else m["en"] + "\n" + m["it"])
            self._say(msg); r.bot.append(msg)
        elif self.step < len(STEPS):
            self.answers[STEPS[self.step]] = (self.answers.get(STEPS[self.step], "") + " " + stored).strip(); self.step += 1
        if new_ids and not self.nudged:                          # data minimisation: tell the patient these details are not needed
            self.nudged = True; msg = PRIVACY_NUDGE; self._say(msg); r.bot.append(msg)
        if self.step < len(STEPS):
            q = _ask(STEPS[self.step], self.lang); self._say(q); r.bot.append(q)
        else:
            r.finished = True; m = self.rules.messages["closing"]; msg = m["en"] if ENGLISH_ONLY else (m["it"] if self.lang == "it" else m["en"]); self._say(msg); r.bot.append(msg)
        self._persist(); return r

    def _escalate(self, a): self.assessment = a if SEV[a.action] >= SEV[self.assessment.action] else self.assessment
    def _audit(self, g, a, text):
        red, counts = redact_with_counts(text)                       # R08: redact BEFORE logging
        self.au.log(self.case_id, "patient_message", agent_version=AGENT_VERSION, rules_version=self.rules.version,
                    rules_fingerprint=self.rules.fingerprint, variant=self.variant, language=a.language, action=a.action,
                    urgency_proposal=a.urgency_proposal, rules_fired=a.rules_fired, flags=a.flags, input_redacted=red,
                    input_sha256=hashlib.sha256(red.encode()).hexdigest(), redaction_counts=counts,
                    processing_error=a.processing_error)

    def summary(self) -> dict:
        a = self.assessment
        s = {"case_id": self.case_id, "variant": self.variant, "language": self.lang,
             "sections": {LABEL[k]: self.answers.get(k, "(not provided)") for k in STEPS},
             "patient_questions_not_answered": self.patient_questions,
             "red_flags_detected": [e for e in a.evidence if e["rule"].startswith("red_flag")],
             "source_note": "Patient-reported text, unverified. Generated by deterministic rules; no clinical inference."}
        if self.variant == "B":
            s["proposed_urgency"] = a.urgency_proposal      # PROPOSAL only -> clinician decides
            s["urgency_reasons"] = a.reasons
        return s

    def _persist(self):
        a = self.assessment
        self.cs.upsert_case({"case_id": self.case_id, "variant": self.variant, "language": self.lang, "action": a.action,
                             "urgency_proposal": a.urgency_proposal, "transcript": self.transcript, "summary": self.summary(),
                             "assessment": a.__dict__})


# ============================================================================================
# 8. CLINICIAN REVIEW -- D/E. Clinician decision workflow. ENFORCED IN CODE (not only in the UI) so that it can be tested. (R05, R12)
# ============================================================================================
DECISIONS = {"approve": "approved", "modify": "approved_modified", "reject": "rejected", "request_info": "info_requested"}
URGENCIES = ("routine", "soon", "emergency")

class ReviewError(ValueError): pass

def _diff(a, b):
    out = []
    for sec in sorted(set(a) | set(b)):
        if a.get(sec) != b.get(sec): out.append(sec)
    return out

def submit_review(cs: ClinicalStore, au: AuditStore, case_id, reviewer, decision, *, reason="", transcript_viewed=False,
                  acknowledged_flags=(), clinician_urgency=None, edited_sections=None, question="", opened_at: datetime | None = None,
                  now: datetime | None = None, rules=None):
    rules = rules or load_rules(); now = now or datetime.now(timezone.utc)
    case = cs.get_case(case_id)
    if not case: raise ReviewError("unknown case")
    if case["status"] not in ("pending", "info_answered"): raise ReviewError(f"case already {case['status']}")
    if decision not in DECISIONS: raise ReviewError("invalid decision")
    if not reviewer.strip(): raise ReviewError("reviewer identity required")
    if not transcript_viewed: raise ReviewError("the full transcript must be opened before deciding")
    a, summ = case["assessment"], case["summary"]
    flags = [e["rule"] for e in a.get("evidence", []) if e["rule"].startswith("red_flag")]
    if case["action"] == "ESCALATE_EMERGENCY":
        missing = [f for f in flags if f not in set(acknowledged_flags)]
        if missing: raise ReviewError("emergency case: acknowledge every red flag individually: " + ", ".join(missing))
    ai_urg = case["urgency_proposal"] if case["variant"] == "B" else None
    agree = None
    if case["variant"] == "B":
        if clinician_urgency not in URGENCIES: raise ReviewError("variant B: commit your own urgency (routine/soon/emergency) first")
        agree = int(clinician_urgency == ai_urg)
    elif clinician_urgency: raise ReviewError("variant A has no urgency field")
    reason = (reason or "").strip()
    need_reason = decision in ("modify", "reject", "request_info") or (decision == "approve" and agree == 0)
    if need_reason and len(reason) < 10: raise ReviewError("a written reason (>=10 chars) is required for this decision")
    edited_fields, edited_summary = [], None
    if decision == "modify":
        edited_summary = edited_sections or {}
        edited_fields = _diff(summ["sections"], edited_summary)
        if not edited_fields: raise ReviewError("modify selected but nothing was changed")
    if decision == "request_info" and not question.strip(): raise ReviewError("write the question for the patient")
    secs = (now - opened_at).total_seconds() if opened_at else None
    rapid = int(secs is not None and secs < rules.th["min_review_seconds"])
    cs.x("""INSERT INTO reviews(case_id,ts,reviewer,decision,reason,edited_summary,edited_fields,transcript_viewed,acknowledged_flags,
            clinician_urgency,ai_urgency,agreement,seconds_open,rapid_review) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
         (case_id, now_iso(), reviewer, decision, reason, json.dumps(edited_summary, ensure_ascii=False) if edited_summary else None,
          json.dumps(edited_fields), 1, json.dumps(list(acknowledged_flags)), clinician_urgency, ai_urg, agree, secs, rapid))
    if decision == "modify":
        summ["sections"] = {**summ["sections"], **edited_summary}; summ["modified_by_clinician"] = True
        cs.x("UPDATE cases SET summary=? WHERE case_id=?", (json.dumps(summ, ensure_ascii=False), case_id))
    if decision == "request_info": cs.add_request(case_id, question.strip())
    cs.set_status(case_id, DECISIONS[decision])
    au.log(case_id, "review_submitted", decision=decision, reason_redacted=redact(reason), edited_fields=edited_fields,
           ai_urgency=ai_urg, clinician_urgency=clinician_urgency, agreement=agree, seconds_open=secs, rapid_review=bool(rapid),
           acknowledged_flags=list(acknowledged_flags), variant=case["variant"], reviewer_role="clinician")
    return DECISIONS[decision]

def patient_answers_request(cs: ClinicalStore, au: AuditStore, case_id, answer, vault: IdentityVault | None = None):
    """The patient answers a clinician's question; the answer is appended and the case returns to the queue."""
    case = cs.get_case(case_id); req = cs.open_request(case_id)
    if not case or not req: raise ReviewError("no open request")
    known = vault.load(case_id) if vault else {}
    stored, ids = pseudonymise(answer, known)                    # R08a: the answer is pseudonymised like any other message
    if vault:
        for t, (lab, val) in ids.items():
            if t not in known: vault.put(case_id, t, lab, val)
    cs.answer_request(case_id, stored)
    case["summary"]["sections"]["Additional"] += f"\n[Answer to clinician question '{req['question']}'] {stored}"
    case["transcript"].append({"role": "patient", "text": stored, "ts": now_iso()})
    cs.x("UPDATE cases SET summary=?,transcript=? WHERE case_id=?", (json.dumps(case["summary"], ensure_ascii=False),
                                                                     json.dumps(case["transcript"], ensure_ascii=False), case_id))
    cs.set_status(case_id, "info_answered")
    au.log(case_id, "info_answered", input_redacted=redact(answer))


# ============================================================================================
# 9. MONITORING -- Oversight and operational monitoring metrics (R05/R09/R10). Descriptive only: no performance claims.
# ============================================================================================
def oversight_metrics(cs: ClinicalStore):
    rv = cs.reviews(); n = len(rv)
    if not n: return {"reviews": 0}
    b = [r for r in rv if r["agreement"] is not None]
    dec = {}
    for r in rv: dec[r["decision"]] = dec.get(r["decision"], 0) + 1
    return {"reviews": n, "decisions": dec,
            "variant_B_urgency_disagreement": f"{sum(1 for r in b if r['agreement']==0)}/{len(b)}" if b else "n/a",
            "median_seconds_open": round(median([r["seconds_open"] for r in rv if r["seconds_open"] is not None] or [0]), 1),
            "rapid_reviews": f"{sum(r['rapid_review'] or 0 for r in rv)}/{n}"}

def operational_metrics(au: AuditStore):
    ev = au.events(event_type="patient_message"); n = len(ev)
    acts = {}
    for e in ev: acts[e["payload"]["action"]] = acts.get(e["payload"]["action"], 0) + 1
    return {"patient_messages": n, "actions": acts,
            "human_review_rate": round(acts.get("ESCALATE_HUMAN_REVIEW", 0) / n, 3) if n else None,
            "processing_errors": sum(1 for e in ev if e["payload"].get("processing_error")),
            "rules_versions_seen": sorted({e["payload"]["rules_fingerprint"] for e in ev})}
