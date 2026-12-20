# Onderzoek vertaalfout (alleen vastgelegd, nog niets gewijzigd)

Opgesteld 20 december 2026. De vertaalfunctionaliteit (`pipeline/translate.py`, de vertaalstappen in `.github/workflows/daily.yml`) is bewust **niet** aangepast.

## 1. Wat er is vastgesteld
Bron: `site/data/status.json` van de laatste run in je repository (19 december 2026).

```
Vertaling: Unable to load weights from pytorch checkpoint file for
'/home/runner/.cache/huggingface/hub/models--Helsinki-NLP--opus-mt-en-nl/snapshots/8aad73b3.../pytorch_model.bin'
at '...pytorch_model.bin'. If you tried to load a PyTorch model from a TF 2.0 checkpoint, please set from_tf=True.
```

Daaruit volgt, met de broncode van `transformers` (4.46 en 4.57, `modeling_utils.load_state_dict`) ernaast:

| Vaststelling | Onderbouwing |
|---|---|
| `torch` en `transformers` zijn wel geïnstalleerd en geïmporteerd | anders was de fout `ModuleNotFoundError` geweest |
| Het modelbestand bestaat en is leesbaar | bij een ontbrekend bestand geeft `transformers` een andere fout (`FileNotFoundError`) |
| De fout komt uit `torch.load(...)` zelf | de melding is een algemene verpakking: **elke** uitzondering van `torch.load` wordt zo gemeld; de echte oorzaak staat alleen in de uitzonderingsketen en niet in de melding |
| Het is geen torch-versieprobleem (< 2.6) | die controle (`check_torch_load_is_safe`) staat vóór het `try`-blok en geeft een andere melding |
| De melding "TF 2.0 checkpoint / from_tf" is misleidend | dat is vaste tekst; er is geen TensorFlow-model in het spel |
| De fout is blijvend | de status van 19 december toont dezelfde fout; een vaste cachesleutel levert elke dag dezelfde cache |

De echte onderliggende fout is **niet** te zien: ik heb geen toegang tot je Actions-logs en de runner-omgeving (huggingface.co is vanuit mijn omgeving niet bereikbaar). Sinds fase 1 legt `run.py` bij een vertaalfout de volledige traceback (inclusief de oorspronkelijke uitzondering) vast in `status.json` (`errors`, regel "Vertaling traceback: ..."). Die staat er na de eerstvolgende run.

## 2. Mogelijke oorzaken (op waarschijnlijkheid, niet bevestigd)
1. **Beschadigd of onvolledig modelbestand in de cache.** `actions/cache` gebruikt de vaste sleutel `opus-mt-en-nl-v1`. Een cache met een bestaande sleutel wordt nooit overschreven: eenmaal een slecht bestand erin, blijft het er elke dag in. `torch.load` meldt dan bijvoorbeeld "failed finding central directory".
2. **`torch.load(weights_only=True)` weigert het oude checkpoint.** Het model is lang geleden als `.bin` (pickle) opgeslagen; de strengere laadmodus kan dat afwijzen. Dit past bij een fout die vanaf de eerste run blijft optreden.
3. **Laden met geheugenmapping (`mmap`) op het runner-bestandssysteem** na terugzetten uit de cache. Minder waarschijnlijk.
4. Onbepaalde versies: `torch` is niet vastgezet en `transformers>=4.44,<5` pakt de nieuwste 4.x. Een nieuwe release kan gedrag wijzigen zonder dat jouw code verandert.

## 3. Hoe de oorzaak zeker wordt (zonder iets te wijzigen)
Eenmalig een extra stap in een tijdelijke kopie van de workflow (of lokaal), vóór de vertaalstap:
```
python - <<'PY'
import os, glob, hashlib, torch, transformers
p = glob.glob(os.path.expanduser("~/.cache/huggingface/hub/models--Helsinki-NLP--opus-mt-en-nl/snapshots/*/pytorch_model.bin"))[0]
print(torch.__version__, transformers.__version__, p, os.path.getsize(p), hashlib.sha256(open(p,"rb").read()).hexdigest())
try: torch.load(p, map_location="cpu", weights_only=True)
except Exception as e: print("weights_only=True:", type(e).__name__, str(e)[:400])
PY
```
Vergelijk de grootte en sha256 met de waarden op de Hugging Face-pagina van het model. Dat onderscheidt oorzaak 1 (grootte/hash klopt niet) van oorzaak 2 (bestand intact, laden geweigerd).

## 4. Mogelijke oplossingen en gevolgen
| Optie | Wat het doet | Gevolg voor de workflow | Beoordeling |
|---|---|---|---|
| A. Eerst diagnose (hierboven) | Zekerheid over de oorzaak | Eén extra run; geen risico | Eerst doen |
| B. Cachesleutel ophogen (`opus-mt-en-nl-v2`) | Gooit een eventueel beschadigde cache weg | Eenmalig ~300 MB download; lost alleen oorzaak 1 op | Eenvoudig; pas na A |
| C. Bij een laadfout één keer opnieuw downloaden (`force_download=True`) | Herstelt beschadigde cache automatisch | Code in `translate.py`; lost alleen oorzaak 1 op | Na A |
| D. Versies vastzetten (`torch`, `transformers`) | Voorkomt verrassingen door nieuwe releases | Onderhoud bij updates | Aanrader, ongeacht de oorzaak |
| E. Model als `safetensors` laden (`use_safetensors=True`) | Omzeilt pickle en `weights_only` (oorzaak 2) | Alleen mogelijk als het model een safetensors-bestand heeft; dat moet eerst worden gecontroleerd | Na A |
| F. Vertalen in een aparte job met eigen cache en eigen time-out | Gegevens worden eerst gecommit; vertaling kan het opslaan nooit meer in gevaar brengen | Workflow-aanpassing | Aanrader op termijn |
| G. Ander gratis model of pakket (bijv. CTranslate2, Argos Translate) | Andere laadroute zonder dit checkpoint | Nieuwe afhankelijkheid, kwaliteit moet worden beoordeeld | Alleen als A–E falen |

## 5. Gevolgen en risico's voor de workflow, nu en na een oplossing
- **Nu:** de fout stopt de pipeline niet (de vertaalstap staat in een `try` en de stappen hebben `continue-on-error`). Gevolg: berichten blijven Engels; elke dag wordt vertaalsoftware geïnstalleerd (torch CPU, enkele honderden MB) en het model geladen zonder resultaat.
- **Opgebouwde achterstand:** `translate_articles` vertaalt standaard maximaal **1000** berichten per run (`limit=1000`). Zodra de vertaling weer werkt, staat de hele achterstand in één run in de wachtrij. Op de gratis runner (alleen CPU) kan dat het **time-outlimiet van 60 minuten** van de job overschrijden; dan wordt de hele job afgebroken en worden de gegevens van die dag niet gecommit. Aanbeveling bij het herstellen: begrenzen tot bijvoorbeeld 50–100 berichten per run, zodat de achterstand over enkele dagen verdwijnt.
- **Bundels:** de MSRC-bundelartikelen hebben een Nederlandse titel en samenvatting; de officiële itemtitels binnen een bundel blijven Engels (productnamen). Dit verandert niets aan de vertaalachterstand en is nu een voordeel: 488 Engelse MSRC-berichten verdwijnen uit de wachtrij.
- Er is geen betaalde dienst nodig voor een van de opties A–G.

## 6. Voorstel
Eerst A uitvoeren (of de traceback uit `status.json` na de eerstvolgende run lezen), dan op basis daarvan B/C/E kiezen, D en F daarbij meenemen, en de limiet per run verlagen. Wijzigingen pas na jouw goedkeuring.
