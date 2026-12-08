"""
snapshot.py - jedna snimka = jeden vektor pevnej dlzky.

PRECO EXISTUJE
--------------
Do tejto chvile mal repozitar dva oddelene vystupy: `guestparse` rekonstruoval
objekty hosta (procesy, moduly, sokety, kontroly) a tlacil ich ako zoznamy,
`perbin` pocital statistiky pamatovych oblasti. Model by sa z toho ucil iba
na pamati a o procesoch hosta by nevedel nic (docs/LIMITACIE.md, L14). Tento
modul obe vetvy spaja: z jednej snimky vyrobi JEDEN vektor, v ktorom su obe.

PRECO PEVNA DLZKA A NIE BINY AKO KANALY
----------------------------------------
Pocet binov zavisi od velkosti a rozlozenia memslotov VM (pri domene
hyptcn-guest ich je 131, pri inej velkosti pamate iny pocet). Keby biny boli
kanaly, model by sa priviazal na jednu velkost pamate. Preto sa cez biny
agreguje - to je cesta (a) z otvoreneho rozhodnutia vo `features/windows.py`.
Cenou je, ze sa straca informacia o tom, KTORA oblast pamate sa menila;
per-bin vektor kvoli tomu nezanika, zostava v perbin.py a v sidecari.

KONTRAKT VEKTORA (dohodnuty, nemeni sa bez dohody)
---------------------------------------------------
Dlzka je MENA - dvadsatdva priznakov plus dve polia o tom, co riadok vobec je:
`ma_predchodcu` a `je_plna`. Poradie je dane poradim v MENA a uklada sa spolu
s datami, aby sa dalo overit.

  Pamat (agregat z bloku "features" v sidecari, ktory pocita C modul; "biny"
  su biny, ktore cez counted_bin prejdu minimom min_bin_pages - nizsie):
     1  mem_changed_ratio   sucet pages_changed / sucet pages_total
     2  mem_bins_active     podiel binov s has_changed = 1
     3  mem_changed_max     najvyssi changed_ratio cez biny
     4  mem_changed_p95     95. percentil changed_ratio cez biny
     5  mem_changed_spread  normalizovana entropia rozdelenia pages_changed
     6  mem_entropy_mean    priemer entropy_mean, vazeny poctom zmenenych stranok
     7  mem_entropy_max     najvyssi entropy_mean cez biny so zmenou
     8  mem_zero_ratio      sucet nulovych stranok / sucet pages_total

  Ktore biny (otazka Q10, odpoved veduceho 2026-11-24, moznost a; nalez F4
  overenia B6b): pod protokolom schemy 3 sa vsetkych osem pamatovych priznakov,
  mem_bins_active vratane, pocita iba z binov s aspon
  analysis.scale.min_bin_pages strankami - z tych istych binov, ktore vstupuju
  do skore (counted_bin je jeden predikat pre extraktor aj pre
  safeguard/features.py NormalizationRule.split_bins, hranica >=). Jedna
  zmenena stranka binu s jednou strankou (MMIO APIC na 0xFEE00000) tak nikdy
  neda mem_changed_max 1,0. min_bin_pages nema predvolenu hodnotu: audit ho
  berie z protokolu, zivy beh z balika (safeguard/bundle.py
  Bundle.min_bin_pages) a kazda starsia cesta poda None vyslovne; None znamena
  kazdy bin (protokoly schemy 1 a 2, archivy spred tejto zmeny).

  Objekty hosta (z guestparse nad tou istou snimkou):
     9  proc_total    10 proc_user    11 proc_kernel   12 proc_new
    13 proc_gone      14 mod_total    15 mod_delta     16 sock_total
    17 sock_listen    18 sock_estab
    19 proc_wx        procesy so strankami zapisovatelnymi a spustitelnymi (W+X)
    20 proc_memfd     procesy s otvorenym alebo spustenym suborom memfd:
    21 chk_syscall_hooks  22 chk_crossview

  O riadku samotnom:
    23 ma_predchodcu  0/1 - bola pred touto snimkou ina?
    24 je_plna        0/1 - je to plna snimka, alebo delta?

  Priznaky 19 a 20 pribudli v schema hyptcn3/snapshot-vektor/4 (2026-11-14,
  guestparse.view.GuestView.memory_patterns). Starsie archivy maju 22
  stlpcov a s novym kontraktom sa nemiesaju.

PAMATOVA CAST SA NEDOPOCITAVA INAK
-----------------------------------
Berie sa vylucne z bloku "features" v sidecari snimky. Ked tam nie je,
funkcia skonci chybou a povie preco. Dopocitat ju tu z obrazu by znamenalo,
ze v jednom datasete by boli cisla z dvoch roznych implementacii a nedalo by
sa spatne zistit, ktory riadok je z ktorej.

Pomery `changed_ratio` sa pritom pocitaju z celych cisel `pages_changed` a
`pages_total`, nie z pola `changed_ratio` - to C tlaci cez printf zaokruhlene
na sest desatinnych miest a maximum ani percentil by potom neboli presne tie
hodnoty, ktore z celych cisel vyjdu.

PRVA SNIMKA RETAZCA
-------------------
Priznaky proc_new, proc_gone a mod_delta potrebuju predchadzajucu snimku.
Pri prvej snimke ziadna nie je. Zvolena cesta: vektor sa NEVYNECHA, ale nesie
pole `ma_predchodcu` = 0 a spomenute tri priznaky su v nom nula. Je to ta ista
dohoda ako `has_changed` v perbin.py - nula, ktora sa da odlisit od nameranej
nuly, lebo vedla nej stoji priznak, ktory hovori, ze sa nemerala. Dovod, preco
nie NaN: matica ide do normalizacie a do okien a NaN by sa cez ne rozliezol;
dovod, preco sa riadok nezahadzuje: pamatova cast prvej snimky namerana je
a zahodit ju by znamenalo zahodit aj ju.

PLNA SNIMKA MA INY FYZIKALNY VYZNAM
-----------------------------------
V plnej snimke nie je voci comu pocitat zmenu: delta writer do nej zapise
vsetky NENULOVE stranky (vmicollect/src/writer_delta.c), takze pages_changed
je pocet nenulovych stranok. Priznaky 1 az 7 preto opisuju cely obsah pamate,
nie jej zmenu, a mem_changed_ratio vyjde presne 1 - mem_zero_ratio. Je to
rovnake cislo s inym vyznamom nez v delta riadku a `ma_predchodcu` to
NEPOKRYVA - to sa tyka iba priznakov 12, 13 a 15.

Riadok preto nesie vlastny priznak `je_plna`. Dnes je plna snimka prva v
retazci, ale pri output.delta_full_every pride aj uprostred sedenia, takze
poradim sa spolahnut neda. Okno, ktore taky riadok obsahuje, sa v
features/windows.py NEPOSKLADA vobec (nie je to rez - riadok je plnohodnotny
casovy krok a vyhodit ho by znamenalo okno bez jedneho kroku).

KTO TO POUZIVA, MUSI `ma_predchodcu` A `je_plna` CITAT.

KRIZOVY ROZDIEL POTVRDZUJE AZ DRUHA SNIMKA
------------------------------------------
Snimka sa cita bez zastavenia VM. Oba prechody krizovej kontroly sa mozu
uzavriet, a predsa kazdy zachyti iny okamih: stranka so spojkou `tasks` sa
precita po forku alebo exite kratkeho procesu a stranka so spojkou
`children/sibling` pred nim. Tak vznikol rozdiel v session
benign-v2-20261022_03_train_bursty (potomok postmastra, pid 450961, iba v
snimke 645). Rozdiel z jednej snimky preto nie je nalez: je v
quality["unconfirmed_findings"] a jeho kontrola je v `inconclusive`. Nalezom
sa stane, ked ten isty rozdiel ukaze aj bezprostredne predchadzajuca snimka
tej istej session; skryty objekt ostava skryty, roztrhnute citanie sa v
dalsej snimke zahoji. `chk_crossview` ostava pocet rozdielov v tejto snimke
(pred potvrdenim), aby sa historicke matice nemenili.
"""

import json
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from guestparse import checks                              # noqa: E402
from guestparse.view import build_view                     # noqa: E402

from .perbin import FeatureError, _chain_parts             # noqa: E402
from .quality import LEGACY_POLICY, BEHAVIOR_POLICY, valid_for  # noqa: E402

SCHEMA = "hyptcn3/snapshot-vektor/4"

MENA = (
    "mem_changed_ratio", "mem_bins_active", "mem_changed_max",
    "mem_changed_p95", "mem_changed_spread", "mem_entropy_mean",
    "mem_entropy_max", "mem_zero_ratio",
    "proc_total", "proc_user", "proc_kernel", "proc_new", "proc_gone",
    "mod_total", "mod_delta",
    "sock_total", "sock_listen", "sock_estab",
    "proc_wx", "proc_memfd",
    "chk_syscall_hooks", "chk_crossview",
    "ma_predchodcu", "je_plna",
)

# Nalezy, ktore su krizovou nezrovnalostou (objekt vidi jeden pohlad a druhy
# nie). Ostatne nalezy kontrol (nerozumne meno modulu, struct module mimo
# oblasti modulov) su iny druh podozrenia a do chk_crossview nepatria.
KRIZOVE_NALEZY = ("process_cross_view", "module_cross_view",
                  "module_name_mismatch")
# Kontrola v summary.inconclusive, do ktorej krizovy rozdiel patri.
KRIZOVA_KONTROLA = {"process_cross_view": "process_cross_view",
                    "module_cross_view": "modules",
                    "module_name_mismatch": "modules"}
_Z_PREDCHODCU = object()


def kluc_nalezu(nalez):
    """Identita rozdielu medzi snimkami: cely zaznam (objekt, pid, smer)."""
    return json.dumps(nalez, sort_keys=True)


def potvrd_krizove(stav, predch_kluce):
    """
    Necha medzi nalezmi iba krizove rozdiely, ktore ukazala aj predchadzajuca
    snimka (`predch_kluce`, None = ziadna); ostatne presunie do
    quality["unconfirmed_findings"] a ich kontrolu oznaci ako neuzavretu.
    Ine nalezy (hook v tabulke volani, text jadra) sa nemenia. Vracia
    nepotvrdene rozdiely.
    """
    q = stav["quality"]
    videne = predch_kluce or frozenset()
    nepotvrdene = [f for f in q["findings"]
                   if f["check"] in KRIZOVE_NALEZY and kluc_nalezu(f) not in videne]
    odlozene = {id(f) for f in nepotvrdene}
    q["findings"] = [f for f in q["findings"] if id(f) not in odlozene]
    q["unconfirmed_findings"] = nepotvrdene
    if nepotvrdene:
        q["inconclusive"] = sorted(set(q["inconclusive"])
                                   | {KRIZOVA_KONTROLA[f["check"]] for f in nepotvrdene})
        q["model_valid"] = False  # historicky vektor: neuzavreta kontrola integrity
    return nepotvrdene


# ------------------------------------------------------------ pomocne vzorce


def percentil95(hodnoty):
    """
    95. percentil metodou najblizsieho poradia (bez interpolacie).

    Bez interpolacie zamerne: vysledok je vzdy niektora z nameranych hodnot,
    takze sa da v zozname binov najst. Pri interpolacii by vznikla hodnota,
    ktoru ziadny bin nema.
    """
    if not hodnoty:
        raise FeatureError("percentil z prazdneho zoznamu")
    s = sorted(hodnoty)
    i = math.ceil(0.95 * len(s)) - 1
    return s[max(i, 0)]


def entropia_rozdelenia(vahy):
    """
    Normalizovana Shannonova entropia rozdelenia vah medzi biny.

    0 = vsetka zmena je v jednom bine, 1 = rovnomerne cez vsetky biny.
    Normalizuje sa log2(pocet binov), nie log2(pocet binov so zmenou -
    inak by dve snimky s roznym poctom dotknutych binov mali obe hodnotu 1.

    Ked je sucet vah nulovy, rozdelenie neexistuje. Vracia sa 0 a je to
    rozoznatelne: mem_bins_active je vtedy tiez 0 a nula v nom iny vyznam
    mat nemoze.
    """
    celkom = sum(vahy)
    if celkom <= 0 or len(vahy) < 2:
        return 0.0
    h = 0.0
    for v in vahy:
        if v > 0:
            p = v / celkom
            h -= p * math.log2(p)
    return h / math.log2(len(vahy))


# ------------------------------------------------------------ pamatova cast


def sidecar_cesta(vmicd_path):
    """Sidecar patri k .vmicd suboru: rovnake meno, ina pripona."""
    if vmicd_path.endswith(".vmicd"):
        return vmicd_path[:-len(".vmicd")] + ".json"
    return vmicd_path + ".json"


def _min_bin_pages(min_bin_pages):
    """min_bin_pages je None (kazdy bin) alebo cele cislo >= 1; ina hodnota je chyba, nie nahradna hodnota."""
    if min_bin_pages is not None and (type(min_bin_pages) is not int or min_bin_pages < 1):
        raise FeatureError(
            "min_bin_pages je None (kazdy bin: protokol schemy 1 alebo 2) alebo cele cislo >= 1 "
            "(analysis.scale.min_bin_pages protokolu schemy 3), nie %r" % (min_bin_pages,))
    return min_bin_pages


def counted_bin(pages_total, min_bin_pages):
    """
    Ci bin s `pages_total` strankami vstupuje do pamatovych priznakov a do
    skore: ma aspon min_bin_pages stranok, alebo minimum nie je (None, kazdy
    bin). Jeden predikat s jednou hranicou (>=) pre extraktor
    (pamat_zo_sidecaru) aj pre normalizer (safeguard/features.py
    NormalizationRule.split_bins): odpoved veduceho na otazku Q10, 2026-11-24.
    """
    _min_bin_pages(min_bin_pages)
    return min_bin_pages is None or pages_total >= min_bin_pages


def pamat_zo_sidecaru(cesta, *, min_bin_pages):
    """
    Osem pamatovych priznakov z bloku "features" v sidecari snimky.

    Kazdy dovod, preco to nejde, je chyba s vysvetlenim - nie nahradna
    hodnota. Vektor s tichou vypnou by vyzeral spravne a nebol by.

    `min_bin_pages` nema predvolenu hodnotu (bez tichej predvolenej hodnoty,
    RIADENIE.md kap. 6 bod 2): pod protokolom schemy 3 je to
    analysis.scale.min_bin_pages a vsetkych osem priznakov sa pocita iba z binov
    s aspon tolkymi strankami (counted_bin; otazka Q10, 2026-11-24); None znamena
    kazdy bin sidecaru (protokoly schemy 1 a 2 a starsie nastroje, ktore ho
    podavaju vyslovne). Kontroly sidecaru idu pred vyberom binov; ked po vybere
    ziaden bin neostane, je to chyba, ktora menuje min_bin_pages.
    """
    _min_bin_pages(min_bin_pages)
    if not os.path.exists(cesta):
        raise FeatureError(
            "snimka nema vedla seba sidecar '%s'. Pamatova cast vektora sa "
            "berie vylucne z bloku 'features' v sidecari (pocita ho C modul) "
            "a inak sa NEDOPOCITAVA." % cesta)
    with open(cesta, encoding="utf-8") as fh:
        doc = json.load(fh)
    blok = doc.get("features")
    if not isinstance(blok, dict) or not isinstance(blok.get("bins"), list):
        raise FeatureError(
            "sidecar '%s' nema blok 'features' so zoznamom 'bins'. Zber musel "
            "bezat s per-bin vektorom zapnutym ([features] v konfiguracii "
            "vmicollect)." % cesta)
    vsetky = blok["bins"]
    if not vsetky:
        raise FeatureError("sidecar '%s': zoznam 'bins' je prazdny" % cesta)
    if blok.get("entropy") is False:
        raise FeatureError(
            "sidecar '%s': entropia bola pri zbere vypnuta, priznaky "
            "mem_entropy_mean a mem_entropy_max sa z neho ziskat nedaju"
            % cesta)
    # Otazka Q10 (2026-11-24): iba biny, ktore vstupuju do skore. Vzorce nizsie sa nemenia.
    bins = [b for b in vsetky if counted_bin(b["pages_total"], min_bin_pages)]
    if not bins:
        raise FeatureError(
            "sidecar '%s': ziaden z %d binov nema aspon min_bin_pages %d stranok; pamatova cast vektora sa "
            "pocita iba z takych binov (analysis.scale.min_bin_pages, otazka Q10)"
            % (cesta, len(vsetky), min_bin_pages))

    pages_total = sum(b["pages_total"] for b in bins)
    pages_changed = sum(b["pages_changed"] for b in bins)
    if pages_total <= 0:
        raise FeatureError(
            "sidecar '%s': sucet pages_total je %d" % (cesta, pages_total))

    # Pomer z celych cisel, nie z pola changed_ratio (to je v subore
    # zaokruhlene na sest desatinnych miest).
    pomery = [b["pages_changed"] / b["pages_total"] if b["pages_total"] else 0.0
              for b in bins]
    zmenene = [b for b in bins if b["has_changed"]]

    # Pocet nulovych stranok binu C netlaci, tlaci ich podiel. Sucin s
    # pages_total je po zaokruhleni presne cele cislo: chyba podielu je
    # nanajvys polovica posledneho tlaceneho miesta, takze pri najvacsom
    # moznom pocte stranok binu zostava hlboko pod jednou strankou.
    nulove = sum(round(b["zero_ratio"] * b["pages_total"]) for b in bins)

    return [
        pages_changed / pages_total,
        sum(1 for b in bins if b["has_changed"]) / len(bins),
        max(pomery),
        percentil95(pomery),
        entropia_rozdelenia([b["pages_changed"] for b in bins]),
        (sum(b["entropy_mean"] * b["pages_changed"] for b in bins)
         / pages_changed) if pages_changed else 0.0,
        max((b["entropy_mean"] for b in zmenene), default=0.0),
        nulove / pages_total,
    ]


# ------------------------------------------------------------ objektova cast


def objekty_z_pohladu(view, layer=None):
    """
    Dvanast objektovych priznakov (bez tych troch, co potrebuju predchodcu)
    plus stav, ktory sa podava dalsej snimke, plus zoznam poznamok.

    Poznamka vznikne vzdy, ked sa nejaky prechod neuzavrel: taky pocet je
    dolna hranica, nie pocet. Do vektora sa zapise, ale v reporte to musi byt
    vidiet - preto sa vracia von, nie iba do logu. Poznamku dostane aj
    snimka, ktorej zoznam procesov uzavrel az prechod dozadu
    (quality["process_walk"] == "prev") alebo ho skratil pred poslednym
    uzlom podla init_task.prev, ktoreho stranka je z ineho okamihu
    (quality["process_walk"] == "tail"); jej pocty su uplne, pri 'tail' az na
    zvyskove riziko z L1 v docs/LIMITACIE.md (exec vedlajsieho vlakna procesu
    na konci zoznamu).

    Kvalita riadku nesie aj vysledok prechodu zoznamu procesov dozadu
    (quality["process_walk_backward"]) a pocty uloh, ktore prechod soketov a
    vzorov pamate preskocil (quality["skipped_tasks"]); navrh protokolu v5,
    kap. 6.2. Oboje sa iba zapisuje: platnost riadku ani vektor nemeni.

    Krizove rozdiely su tu este nepotvrdene; `stav["krizove_kluce"]` ich
    nesie do dalsej snimky a potvrdzuje ich vektor_snimky (potvrd_krizove).

    `layer` je vrstva `tasks_walk` sidecaru snimky (balik F; None, ked ju
    zberac nezapisal): zoznam procesov z nej ma prednost (view.processes,
    LAYER_RULE). Sokety a vzory pamate sa citaju zo snimky iba pre procesy,
    ktorych stranka task_struct sa s vrstvou zhoduje ('in_snapshot'); vysledok
    vrstvy je v quality["process_layer"] (iba zapis).
    """
    # The CLI already repairs KASLR changes; library callers (training and
    # online scoring) must do the same before comparing kernel pointers.
    if view.ktext_shift is None:
        raise FeatureError("profil sa neda ukotvit: " + view.resolve_problem())
    ukotvenie = []
    mismatch = view.profile_boot_mismatch()
    if mismatch:
        ok, info = view.reanchor()
        if not ok or view.profile_boot_mismatch():
            raise FeatureError("NESULAD PROFILU pri vypocte priznakov: %s" % info)
        ukotvenie.append("profil: preukotvenie KASLR o %+d" % info["delta"])
    p = view.processes(layer=layer) if layer is not None else view.processes()
    m = view.modules()
    v_snimke = [pr for pr in p["processes"] if pr.get("in_snapshot", True)]
    s = view.sockets(procs=v_snimke)
    vz = view.memory_patterns(procs=v_snimke)
    c = checks.check_all(view, procs=p.get("snapshot", p), mods=m)

    pozn = list(ukotvenie)
    for meno, res in (("procesy", p), ("moduly", m), ("sokety", s), ("vzory pamate", vz)):
        if res["truncated"]:
            pozn.append("%s: prechod sa neuzavrel (%s), pocet je dolna hranica"
                        % (meno, res["stop_reason"]))
    if p.get("walk") == "prev":
        pozn.append("procesy: zoznam dopredu sa neuzavrel (%s), uzavrel ho prechod dozadu"
                    % p["forward_stop_reason"])
    if p.get("walk") == "tail":
        dokaz = "uzol odstraneny" if p.get("tail_content") == "deleted" else "obsah vlakna"
        pozn.append("procesy: zoznam dopredu sa neuzavrel (%s), stranka posledneho uzla podla "
                    "init_task.prev je z ineho okamihu (%s); zoznam je bez neho"
                    % (p["forward_stop_reason"], dokaz))
    if p.get("walk") == "meet":
        uzol = p["stale_node"]
        pozn.append("procesy: zoznam dopredu sa neuzavrel (%s), zhodne casti dopredu a dozadu sa "
                    "stretli na uzle z ineho okamihu (pid %d %s, %s)"
                    % (p["forward_stop_reason"], uzol["pid"], uzol["comm"],
                       "zapocitany" if uzol["counted"] else "nezapocitany"))
    vrstva = p.get("layer")
    if vrstva is not None and not vrstva["used"]:
        pozn.append("procesy: vrstva dociatania sa nepouzila (%s)" % vrstva["reason"])
    if vrstva is not None and vrstva["used"] and vrstva["mismatch"]:
        pozn.append("procesy: %d proces(y) vrstvy nesedia so strankou task_struct v snimke, "
                    "ich sokety a vzory pamate sa necitali" % vrstva["mismatch"])
    if p.get("skipped_links"):
        pozn.append("procesy: %d odkaz(y) preskakuju proces ukonceny pocas citania"
                    % p["skipped_links"])
    if p.get("deleted_links"):
        pozn.append("procesy: %d odkaz(y) cez uzol odstraneny pocas citania (LIST_POISON2)"
                    % p["deleted_links"])
    if vz.get("skipped_wx"):
        pozn.append("vzory pamate: W+X sa nepocitalo pre %d proces(y) (neplatne tabulky stranok), "
                    "pocet je dolna hranica" % len(vz["skipped_wx"]))
    if c["summary"]["inconclusive"]:
        pozn.append("neuzavrete kontroly: %s"
                    % ", ".join(c["summary"]["inconclusive"]))

    sokety = s["sockets"]
    stav = {
        "pids": frozenset(pr["pid"] for pr in p["processes"]),
        "mod_total": m["count"],
        "krizove_kluce": frozenset(kluc_nalezu(f) for f in c["findings"]
                                   if f["check"] in KRIZOVE_NALEZY),
        "quality": {
            "traversals_complete": not any(r["truncated"] for r in (p, m, s, vz)),
            # Ktore prechody sa neuzavreli (pravidlo invalid_rows protokolu v4).
            "truncated_traversals": [meno for meno, r in (("processes", p), ("modules", m),
                                                          ("sockets", s), ("memory_patterns", vz))
                                     if r["truncated"]],
            "behavior_valid": not any(r["truncated"] for r in (p, m, s, vz)),
            "inconclusive": list(c["summary"]["inconclusive"]),
            "findings": c["findings"],
            # Legacy 22-column validity also needs the integrity count checks.
            # The primary 18-column model uses behavior_valid instead.
            "model_valid": not any(r["truncated"] for r in (p, m, s, vz))
                and not (set(c["summary"]["inconclusive"]) - {"text_integrity"}),
            # Smer, ktorym sa zoznam procesov uzavrel (view.processes).
            "process_walk": p.get("walk"),
            # Prechod dozadu pri kazdom riadku {closed, agrees} (view.processes); iba zapis.
            # None, ked sa zoznam vobec neprechadzal (profilu chyba offset alebo init_task).
            "process_walk_backward": dict(p["backward"]) if "backward" in p else None,
            # Vrstva dociatania zoznamu procesov (balik F, LAYER_RULE): pouzita alebo preco nie, pocet
            # pokusov zberaca, nezhody so snimkou a vysledok pravidiel nad samotnou snimkou. Iba zapis;
            # None, ked sidecar vrstvu nema.
            "process_layer": dict(vrstva) if vrstva is not None else None,
            # Procesy s W+X strankami alebo memfd (pid, comm, druh).
            "memory_patterns": [{k: v for k, v in x.items() if k in ("pid", "comm", "kind")}
                                for x in vz["patterns"]],
            # Procesy vynechane z W+X (pid, comm, dovod); ich stranky v proc_wx chybaju.
            "skipped_wx": [dict(x) for x in vz.get("skipped_wx", [])],
            # 'skipped_tasks' z view.sockets a view.memory_patterns: ulohy, ktore prechod
            # preskocil (task_struct, subory alebo tabulky stranok sa nedali prelozit), takze
            # ich sokety a stranky v poctoch chybaju a riadok ostava platny. Iba zapis;
            # None, ked prechod pocet nevratil.
            "skipped_tasks": {"sockets": s.get("skipped_tasks"),
                              "memory_patterns": vz.get("skipped_tasks")},
        },
    }
    hodnoty = {
        "proc_total": p["count"],
        "proc_user": sum(1 for pr in p["processes"]
                         if not pr["kernel_thread"]),
        "proc_kernel": sum(1 for pr in p["processes"] if pr["kernel_thread"]),
        "mod_total": m["count"],
        "sock_total": s["count"],
        "sock_listen": sum(1 for so in sokety if so["state"] == "LISTEN"),
        "sock_estab": sum(1 for so in sokety if so["state"] == "ESTABLISHED"),
        "proc_wx": vz["wx_processes"],
        "proc_memfd": vz["memfd_processes"],
        "chk_syscall_hooks": c["summary"]["syscall_hooks"],
        "chk_crossview": sum(1 for f in c["findings"]
                             if f["check"] in KRIZOVE_NALEZY),
    }
    return hodnoty, stav, pozn


# ------------------------------------------------------------ jedna snimka


def vektor_snimky(snapshot, profil, seq=None, predch=None, cursor=None,
                  predch_krizove=_Z_PREDCHODCU, *, min_bin_pages):
    """
    Vektor jednej snimky retazca. Vracia (vektor, stav, poznamky).

    `seq` urcuje, po ktoru cast retazca sa stav pamate rekonstruuje (rovnako
    ako 'vmicollect restore --until'); None znamena poslednu cast.
    `predch` je `stav` z predchadzajucej snimky, alebo None pri prvej.
    `cursor` (guestparse.image.ChainCursor) rekonstruuje pamat inkrementalne;
    vysledok je rovnaky ako bez neho.
    `predch_krizove` su `krizove_kluce` bezprostredne predchadzajucej snimky
    (None = ziadna); bez neho sa beru z `predch`. Volajuci ho podava zvlast,
    lebo potvrdenie rozdielu nezavisi od platnosti vstupov predchodcu.
    `min_bin_pages` (bez predvolenej hodnoty) urcuje biny pamatovej casti:
    pamat_zo_sidecaru; None = kazdy bin.
    """
    heads = _chain_parts(snapshot, until_seq=seq)
    # 'full' je z hlavicky .vmicd suboru tejto snimky, nie z poradia v
    # retazci: pri output.delta_full_every je plna snimka aj uprostred.
    je_plna = 1 if heads[-1]["full"] else 0
    pamat = pamat_zo_sidecaru(sidecar_cesta(heads[-1]["path"]), min_bin_pages=min_bin_pages)
    from .contract import validate_sidecar
    with open(sidecar_cesta(heads[-1]["path"]), encoding="utf-8") as fh:
        side = json.load(fh)
    layout = validate_sidecar(side)
    if predch is not None and predch.get("layout", layout) != layout:
        raise FeatureError("zmena rozlozenia pamate pocas sedenia")

    shared = cursor is not None and seq is not None
    image = cursor.image_at(seq) if shared else None
    view, img = build_view(snapshot, profil, until_seq=seq, image=image)
    try:
        obj, stav, pozn = objekty_z_pohladu(view, layer=side.get("tasks_walk"))
    finally:
        if not shared:
            img.close()

    stav["layout"] = layout
    stats = side.get("stats", {})
    if stats.get("read_errors", 0) or stats.get("filled_zero", 0):
        stav["quality"]["model_valid"] = False
        stav["quality"]["behavior_valid"] = False
        pozn.append("chyby citania RAM: vektor sa nesmie skorovat")
    if predch_krizove is _Z_PREDCHODCU:
        predch_krizove = predch.get("krizove_kluce") if predch is not None else None
    nepotvrdene = potvrd_krizove(stav, predch_krizove)
    if nepotvrdene:
        pozn.append("krizovy rozdiel bez potvrdenia predchadzajucou snimkou: %s"
                    % ", ".join(sorted({f["check"] for f in nepotvrdene})))

    if predch is None:
        proc_new = proc_gone = mod_delta = 0
        ma_predchodcu = 0
    else:
        proc_new = len(stav["pids"] - predch["pids"])
        proc_gone = len(predch["pids"] - stav["pids"])
        mod_delta = stav["mod_total"] - predch["mod_total"]
        ma_predchodcu = 1

    vektor = pamat + [
        obj["proc_total"], obj["proc_user"], obj["proc_kernel"],
        proc_new, proc_gone,
        obj["mod_total"], mod_delta,
        obj["sock_total"], obj["sock_listen"], obj["sock_estab"],
        obj["proc_wx"], obj["proc_memfd"],
        obj["chk_syscall_hooks"], obj["chk_crossview"],
        ma_predchodcu, je_plna,
    ]
    if len(vektor) != len(MENA):
        raise FeatureError("vektor ma %d cisel, kontrakt ma %d"
                           % (len(vektor), len(MENA)))
    return [float(x) for x in vektor], stav, pozn


# ------------------------------------------------------------ cely retazec


def _vsetky_hlavicky(snapshot):
    """Hlavicky VSETKYCH retazcov v adresari, zoradene podla seq."""
    from guestparse.image import VmicdImage
    if os.path.isdir(snapshot):
        podla_retazca = {}
        for name in sorted(os.listdir(snapshot)):
            if not name.endswith(".vmicd"):
                continue
            try:
                h = VmicdImage.header(os.path.join(snapshot, name))
            except (ValueError, OSError) as exc:
                raise FeatureError("neplatna hlavicka snimky %s: %s" % (name, exc)) from exc
            podla_retazca.setdefault(h["chain_id"], []).append(h)
        heads = sorted((h for hs in podla_retazca.values() for h in hs),
                       key=lambda h: h["seq"])
        if len({h["seq"] for h in heads}) != len(heads):
            raise FeatureError("duplicitne seq: adresar obsahuje viac zberov")
        return heads
    h = VmicdImage.header(snapshot)
    if not h["full"]:
        from .perbin import FeatureError
        raise FeatureError(
            "%s je delta bez baseline - bez predchadzajucich casti sa "
            "stav pamate zrekonstruovat neda. Zadaj adresar s retazcom."
            % snapshot)
    return [h]


# ------------------------------------------------------------ cely retazec


def retazec(snapshot, profil, max_medzera_s=7.5, *, quality_policy=LEGACY_POLICY, min_bin_pages):
    """
    Cely retazec snimok: matica (cas x dlzka MENA) a mena priznakov.

    Riadky su v poradi seq, teda v case. Ku kazdemu riadku sa vracia aj id
    snimky, jej cas a trvanie spracovania - trvanie je udaj do kapitoly o
    real-time a nema zmysel ho merat zvlast inym behom.

    `min_bin_pages` (bez predvolenej hodnoty) ide do kazdeho riadka
    (vektor_snimky, pamat_zo_sidecaru): audit protokolu schemy 3 poda
    analysis.scale.min_bin_pages, starsie cesty None (kazdy bin).
    """
    # Kolektor pri dlhsom behu rozdeli retazec: kazda nova PLNA snimka
    # zacina novy retazec (chain_id), seq pokracuje. Features sa musia
    # pocitat nad VSETKYMI retazcami v poradi seq - inak by dlhe sedenia
    # potichu prisli o vsetko okrem posledneho useku.
    if quality_policy not in (LEGACY_POLICY, BEHAVIOR_POLICY):
        raise ValueError("unsupported feature quality policy")
    _min_bin_pages(min_bin_pages)
    heads = _vsetky_hlavicky(snapshot)
    # Jeden kurzor na sedenie: kazda cast retazca sa indexuje raz, nie znova
    # pri kazdej dalsej snimke (vysledok je rovnaky ako open_image do seq).
    from guestparse.image import ChainCursor
    cursor = ChainCursor(snapshot) if os.path.isdir(snapshot) else None
    try:
        return _retazec_cyklus(snapshot, profil, max_medzera_s, quality_policy, heads, cursor,
                               min_bin_pages=min_bin_pages)
    finally:
        if cursor is not None:
            cursor.close()


def _retazec_cyklus(snapshot, profil, max_medzera_s, quality_policy, heads, cursor, *, min_bin_pages):
    matica, snimky, poznamky, trvania = [], [], [], []
    seqs, casy, quality, perbin, chains = [], [], [], [], []
    biny, layout = None, None
    predch = krizove = None
    previous = None
    for h in heads:
        from .contract import validate_sidecar
        from .windows import perbin_zo_sidecaru
        sidepath = sidecar_cesta(h["path"])
        with open(sidepath, encoding="utf-8") as fh:
            side = json.load(fh)
        current_layout = validate_sidecar(side)
        if (side["seq"] != h["seq"] or side["output"]["full"] != h["full"]
                or str(side["output"]["chain_id"]) != str(h["chain_id"])):
            raise FeatureError("sidecar nepatri k hlavicke snimky")
        if layout is not None and layout != current_layout:
            raise FeatureError("zmena rozlozenia pamate pocas sedenia")
        layout = current_layout
        now = float(side["timestamp_unix"])
        if previous is not None and (h["seq"] != previous[0] + 1
                or not 0 < now - previous[1] <= max_medzera_s):
            predch = krizove = None
        t0 = time.monotonic()
        vektor, stav, pozn = vektor_snimky(snapshot, profil, h["seq"], predch, cursor, krizove,
                                           min_bin_pages=min_bin_pages)
        trvania.append(time.monotonic() - t0)
        matica.append(vektor)
        snimky.append(os.path.basename(h["path"])[:-len(".vmicd")])
        poznamky.append(pozn)
        ids, values = perbin_zo_sidecaru(sidepath)
        if biny is not None and biny != ids:
            raise FeatureError("zmena identity binov pocas sedenia")
        biny = ids
        perbin.append(values.tolist())
        q = dict(stav["quality"])
        q["read_errors"] = side["stats"]["read_errors"]
        q["filled_zero"] = side["stats"]["filled_zero"]
        q["model_valid"] = q["model_valid"] and not q["read_errors"] and not q["filled_zero"]
        q["behavior_valid"] = q["behavior_valid"] and not q["read_errors"] and not q["filled_zero"]
        quality.append(q)
        seqs.append(h["seq"])
        casy.append(now)
        chains.append(str(side["output"]["chain_id"]))
        predch = stav if valid_for(q, quality_policy) else None
        krizove = stav["krizove_kluce"]
        previous = h["seq"], now
    return {
        "schema": SCHEMA,
        "mena": list(MENA),
        "matica": matica,
        "snimky": snimky,
        "poznamky": poznamky,
        "trvanie_s": trvania,
        "seq": seqs, "casy": casy, "quality": quality,
        "valid": [valid_for(q, quality_policy) for q in quality],
        "quality_policy": quality_policy,
        "perbin": perbin, "biny": list(biny or ()), "chain_ids": chains,
        "layout": layout, "max_medzera_s": max_medzera_s,
    }
