# Predregistrácia kampane protokolu v5

Dokument vypísal `dokazy/F/predregistracia_f.py` (kópia `dokazy/G4/predregistracia.py` s kapitolou 7) z protokolu, z adresára kampane po `init` a z denníka odchýlok, na commite `320a35753a9ee2e38e9113acf05d90d12176fec9`. Nič v ňom nie je zapísané ručne. Hodnoty sú tie, ktoré platia pre kampaň. Ich pravidlá sú v [NAVRH_PROTOKOL_V5.sk.md](NAVRH_PROTOKOL_V5.sk.md) a v protokole. Po zázname G4 sa nemenia. Každá zmena je odchýlka (kap. 11.3) a zapíše sa do [ODCHYLKY_V5.sk.md](ODCHYLKY_V5.sk.md).

## 1. Zmrazené súbory

| čo | cesta | sha256 |
|---|---|---|
| protokol (bajty) | `config/collection-v5.json` | `3465e33d0845f71dc802aa64e045c85db52ee85e91ff21bfc2cc1a48da288843` |
| väzba stupňa G0 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `fc50f3899e9c7f5c2d396ca782a5c2538de3dedb355753cb8b154a864dcb3f17` |
| väzba stupňa G1 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `51d131ee22db77a1ad5599ed84924828ae03bb56efb8e3785c072d6153d3e82c` |
| väzba stupňa G2 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `338010809d1fef34959c715f473e0da66dec56eebe72bc3708b3cbe8207dd192` |
| kampaň `20261211T061623566924Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261211T061623566924Z_server-normal-v5/campaign.json` | `c61cb9d71fd6f91c0f1670f685cafcc13edcc1b78f80af17eb286bb306cfc4ec` |
| kampaň `20261211T061623566924Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261211T061623566924Z_server-normal-v5/plan.json` | `d116bfdd6073e2085c0a49ee559fffde03e3893d58bdf82f9e58850e8943afd5` |
| kampaň `20261211T061623566924Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261211T061623566924Z_server-normal-v5/protocol.json` | `3465e33d0845f71dc802aa64e045c85db52ee85e91ff21bfc2cc1a48da288843` |
| kód merania (`scripts/gates.py` measurement_sha256) | strom na `320a35753a9e` | `53e2384fcdb3741ba039e8d4318561b112e7e231aac8ff378415541b7edd2a24` |
| denník odchýlok (56 zápisov) | `docs/ODCHYLKY_V5.sk.md` | `a235646b35c47a7429d8ee7d45a7b0416c1cf17fb7ae5c0194a9e86ceacae6d3` |

## 2. Tvrdenia a pravidlo rozhodnutia

Pravidlo rozhodnutia je kap. 8.4 návrhu, štatistika kap. 9. Hranice m sú z nulového generátora G1 (kap. 10.2, 10.9), `analysis.<tvrdenie>` protokolu:

| tvrdenie | štatistika | proti metódam | m | pravidlo m |
|---|---|---|---|---|
| K1 | I = 1 - loss(M)/loss(Z) per boot | Z3, Z5 | 0.030188054858001488 | 95th percentile on >= 20 structure-free seeds (G1) |
| K2a | D = share of detected interventions of M minus that of Z per boot | Z1, Z2, Z4:load, Z4:residual | 0.004166666666666667 | 95th percentile on >= 20 structure-free seeds (G1) |
| K2b | D = share of detected interventions of M minus that of Z per boot | Z3, Z5 | 0.004166666666666667 | 95th percentile on >= 20 structure-free seeds (G1) |

Znenia záverov: `analysis.wording` (998 znakov JSON), štatistika: `analysis.statistics`, sha256 sekcie `analysis` (JSON so zoradenými kľúčmi): `c5dfc83cf8db1a6bd13dc4f7a7dd693cfe25a00bb1465aac8cfbe176296b16f7`.

## 3. Metódy, stĺpce a prílohy

- Metódy (`analysis.methods`): Z0, Z1, Z2, Z3, Z4, Z5, M; seedy `analysis.seeds` [0, 1, 2, 3, 4].
- Stĺpce (`analysis.columns`, 20): differenced 4, dropped 2, neural 10, rule 3, rule_differenced 1.
  - differenced: `proc_user`, `proc_wx`, `sock_estab`, `sock_total`
  - dropped: `proc_gone`, `proc_new`
  - neural: `mem_bins_active`, `mem_changed_max`, `mem_changed_p95`, `mem_changed_ratio`, `mem_changed_spread`, `mem_entropy_max`, `mem_entropy_mean`, `mem_zero_ratio`, `proc_kernel`, `proc_total`
  - rule: `mod_delta`, `mod_total`, `proc_memfd`
  - rule_differenced: `sock_listen`
- Mriežky: Z1 `{"moving_average_rows": [2, 4, 8, 16, 32], "cusum_shift": [0.0, 0.25, 0.5, 1.0, 2.0]}`; Z3 `{"ewma_alpha": [0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 1.0]}`; Z5 `{"ridge_alpha": [0.0001, 0.001, 0.01, 0.1, 1.0, 10.0, 100.0, 1000.0, 10000.0]}`
- Prílohy finálneho vyhodnotenia (`analysis.attachments`, kap. 10.8): series, losses, copies, note.

## 4. Plán kampane

- Kampaň `20261211T061623566924Z_server-normal-v5`, režim `campaign`, plán `server-normal-v5`, prefix skupín `v5-`, 132 session, 44 skupín, plánovaných 132.0 h zberu.
- Session podľa `vm`: a 66, b 66.
- Session podľa `role`: calibration 24, dev 12, test_benign 36, test_controls 24, train 36.
- Session podľa `scenario`: corp_high 33, corp_low 33, eshop_high 33, eshop_low 33.
- Inline G3b (G3B_INLINE_RULE): skúšobné skupiny v5-train-1, v5-train-2, v5-train-3, v5-train-4, v5-train-5, v5-train-6, v5-train-7, v5-train-8, v5-train-9, v5-train-10, v5-train-11, v5-train-12, v5-dev-1, v5-dev-2 (podiel 0.3); zastavenie pri zamietnutiach pre neplatné riadky mimo okien nad 0.15 plánovaných session skúšobných skupín (G3B_INVALID_RULE).
- Archív (ROOTS_RULE), korene v poradí: `usb` → `/mnt/archiv/campaigns` (rezerva 32212254720 B); `hdd` → `/home/eh/hyptcn3-archiv` (rezerva 107374182400 B).
- Pod podlahou oboch koreňov (FLOOR_RULE): režim `features_only`.
- Kompresia archívu: `zstd`.

## 5. Kvalita, náhrady a zastavenie

- Neplatné riadky: `invalid_rows.max` 2, `min_score_coverage` 0.8194444444444444 (= 590 z 720 cyklov).
- Náhrady: `replacement.max_per_campaign` 20, tá istá vm, role, scenario, za audit_rejected, capture_incomplete.
- Skoré zastavenie (`audit.early_stop`, kap. 7.5): `periodicity_stops` True; miery označených riadkov na typ: naprazdno 0.3333333333333333, restart_databazy 0.5, udrzba_zaloha 0.25, zamok_tabulky 0.16666666666666666, zataz_pamate 0.2, zla_konfiguracia_sluzby 0.25.
- `audit.rule_closed_rows_max` 0, `audit.collector_majflt_max` 0, `audit.warnings_allowed` 4 vzory.
- Očakávané počty výnimiek (`exceptions.*.expected`, kap. 11.4): collector_warnings 5, event_traffic_exit 0, event_unit_restarts 6, event_window_health_checks 12, event_window_journal 3612, event_window_nginx_errors 40845, event_window_requests 312785, inconclusive_integrity 720, invalid_rows 0, rule_closed_rows 0, unconfirmed_findings 5.

## 6. Odchýlky do zmrazenia

Denník odchýlok má pri zmrazení 56 zápisov (1 až 56). Každý zápis má dátum, odchýlku, od čoho, kto rozhodol a dôvod. Zápisy sa nemažú ani neprepisujú; ďalšie pribudnú iba novým zápisom.

## 7. Podmienky prostredia a riziká po balíku F

- Plánovač I/O disku pracovného úložiska zberov (`/home/eh/projects/hyptcn3/data/collections` na `sda`) pri vypísaní, `/sys/block/sda/queue/scheduler`: `none mq-deadline [bfq]`. Podmienka kampane podľa zápisu 53 (vybraný je plánovač v hranatých zátvorkách):

> | 53 | 2026-12-10 | Podmienka prostredia kampane: plánovač BFQ na SSD `sda` (`echo bfq \| pcc-sudo tee /sys/block/sda/queue/scheduler`, od 2026-12-10T14:01:39Z), návrat na mq-deadline po kampani alebo skôr, ak BFQ meranie zhorší. Váhy `IOWeight=20` scope auditu (`collection.BACKGROUND_SCOPE`) sa pod BFQ uplatnia (`io.bfq.weight` 20, overené pri audite `g2-a-e11-4`). Merací pár: `g2-b-e10-4` (eshop_high, zber vedľa auditu s váhou 20, obe v `system.slice` ako v kampani) bez varovania `zapisovac`; medián PSI io počas zberu na VM b 34,0 → 22,9, na VM a (e11-3 → e11-4) 30,7 → 30,8; audity vedľa zberu 59–66 min pod BFQ proti 69–101 predtým. BFQ nebolo merané pri prekrytých zberoch (riadok 54). Cena: živý watch parity (G2) pod BFQ zaostane a LAG_RULE ho ukončí po 2 riadkoch; kritérium nesie dobeh (odpoveď ku Q116). Kampaň watch nespúšťa. Hranice ani `audit.warnings_allowed` sa nemenia. | prostredie zberu (mq-deadline na `sda`), riadok 47 | vlastník (súhlas so sudo priamo v relácii, `dokazy/F/suhlas_bfq_20261210T140428Z.md`); vedúci (pokyn 2026-12-10T14:10Z, možnosť a) | Varovanie `zapisovac` pri súbehu zberu s auditom druhej VM (`g2-b-e10-3`) by pri 132 session mohlo vyčerpať limit náhrad 20; mq-deadline neberie priority ani váhy cgroup |

- Poradie štartu VM podľa zápisu 54:

> | 54 | 2026-12-10 | Postupný štart kampane po balíku F: `campaign.py launch … --vm b` sa spustí až po skončení prvého zberu VM a, nie o 5 min (mení riadok 47). Pilot ukázal, že ani posun 5 min nestačí: prekryté zbery `g2-a-e09-4` a `g2-b-e08-3` mali 35 a 10 nepovolených varovaní `zapisovac` po celý čas prekrytia; striedavé zbery (zber jednej VM počas auditu druhej) ich nemali. | riadok 47 (posun 5 min); blok súhlasov, bod 3 („o 5 minút `--vm b`“) | vykonávateľ (ZADANIE_F §6; ten istý príkaz neskôr, vlastník o tom informovaný pred launchom); rozbor `dennik/F.md` 2026-12-09 | Dva súbežné zbery preťažia SSD bez DRAM aj mimo plných snímok |

- Archívne korene a disky VM (riziko z Q146: archív zapisovaný na disk diskov VM počas zberu druhej VM, mechanizmus zastavenia databázy hosťa v `g2-b-w02-4`):
  - `usb` → `/mnt/archiv/campaigns` na `sdd`: iný disk ako disky VM
  - `hdd` → `/home/eh/hyptcn3-archiv` na `sdb`: ten istý disk ako `vms/hyptcn-lab-a.qcow2`, `vms/hyptcn-lab-b.qcow2`, riziko platí, zamietnutia pri archíve na tento koreň sa rozoberajú v `dennik/G5b.md`

