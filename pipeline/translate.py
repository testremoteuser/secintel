"""Gratis Engels-Nederlands vertaling met een model dat in GitHub Actions zelf draait."""
import re

MODEL = "Helsinki-NLP/opus-mt-en-nl"
NL_WORDS = re.compile(r"\b(de|het|een|van|voor|niet|zijn|wordt|bij|naar|ook|aan|dat|deze|door)\b", re.I)
EN_WORDS = re.compile(r"\b(the|of|and|to|in|for|is|are|on|with|that|has|have|by|from|an)\b", re.I)
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def is_english(text):
    return len(EN_WORDS.findall(text)) > len(NL_WORDS.findall(text))


def sentences(text):
    return [s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s]


def load_model():
    """Geeft een functie die een lijst Engelse zinnen vertaalt."""
    import torch
    from transformers import MarianMTModel, MarianTokenizer
    tokenizer = MarianTokenizer.from_pretrained(MODEL)
    model = MarianMTModel.from_pretrained(MODEL).eval()

    def run(batch):
        out = []
        with torch.no_grad():
            for i in range(0, len(batch), 16):
                enc = tokenizer(batch[i:i + 16], return_tensors="pt", padding=True, truncation=True, max_length=400)
                out += tokenizer.batch_decode(model.generate(**enc, max_new_tokens=400, num_beams=2),
                                              skip_special_tokens=True)
        return out
    return run


def keep(original, translated):
    """Houd het origineel als de vertaling leeg is of een CVE-nummer kwijtraakt."""
    lost = {c.upper() for c in CVE.findall(original)} - {c.upper() for c in CVE.findall(translated)}
    return original if lost or not translated.strip() else translated.strip()


def translate_articles(articles, translator=None, limit=1000):
    """Vertaalt titel en samenvatting van nog niet vertaalde, automatische Engelse berichten."""
    queue = [a for a in articles if a.get("analysisType") == "automatisch" and not a.get("original")
             and is_english(f"{a['title']} {a['summary']}")][:limit]
    if not queue:
        return 0
    translator = translator or load_model()
    parts = [[a["title"], *sentences(a["summary"])] for a in queue]
    result = iter(translator([s for p in parts for s in p]))
    for a, source in zip(queue, parts):
        done = [keep(s, next(result)) for s in source]
        a["original"] = {"title": a["title"], "summary": a["summary"]}
        a["title"], a["summary"] = done[0], " ".join(done[1:])
    return len(queue)
