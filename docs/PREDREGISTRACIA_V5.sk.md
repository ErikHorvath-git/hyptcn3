# Predregistrácia kampane protokolu v5

Dokument vypísal `dokazy/G4/predregistracia.py` z protokolu, z adresára kampane po `init` a z denníka odchýlok, na commite `1975ff91a0c92690a20077de5a34783ded4c2a51`. Nič v ňom nie je zapísané ručne. Hodnoty sú tie, ktoré platia pre kampaň. Ich pravidlá sú v [NAVRH_PROTOKOL_V5.sk.md](NAVRH_PROTOKOL_V5.sk.md) a v protokole. Po zázname G4 sa nemenia. Každá zmena je odchýlka (kap. 11.3) a zapíše sa do [ODCHYLKY_V5.sk.md](ODCHYLKY_V5.sk.md).

## 1. Zmrazené súbory

| čo | cesta | sha256 |
|---|---|---|
| protokol (bajty) | `config/collection-v5.json` | `a8bb7cfe8f139d4ab29d3048caeda0e1b7d20f735e6b02fabad8ce7e3f410ab3` |
| väzba stupňa G0 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `fc50f3899e9c7f5c2d396ca782a5c2538de3dedb355753cb8b154a864dcb3f17` |
| väzba stupňa G1 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `51d131ee22db77a1ad5599ed84924828ae03bb56efb8e3785c072d6153d3e82c` |
| väzba stupňa G2 (`scripts/gates.py` stage_binding) | `config/collection-v5.json` | `338010809d1fef34959c715f473e0da66dec56eebe72bc3708b3cbe8207dd192` |
| kampaň `20261207T082923846959Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261207T082923846959Z_server-normal-v5/campaign.json` | `c5cb2b86c7dd8d914f347d6e0d937973da6d95f9ed3bc613b65754acbd53304b` |
| kampaň `20261207T082923846959Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261207T082923846959Z_server-normal-v5/plan.json` | `aece8dee1a169da658699bfbefdcd6108132fbb63332fab5cf535282b2a5e4ec` |
| kampaň `20261207T082923846959Z_server-normal-v5` | `/home/eh/projects/hyptcn3/data/campaigns/20261207T082923846959Z_server-normal-v5/protocol.json` | `a8bb7cfe8f139d4ab29d3048caeda0e1b7d20f735e6b02fabad8ce7e3f410ab3` |
| kód merania (`scripts/gates.py` measurement_sha256) | strom na `1975ff91a0c9` | `cf2e1ca08bece6aad606a2db225072729c6958c0ba6d21103b71523c88d4e97d` |
| denník odchýlok (40 zápisov) | `docs/ODCHYLKY_V5.sk.md` | `5c9e50d6d6222188389c170b7eefd2a233f8ccb0f5a77c05b92405090f3ee424` |

## 2. Tvrdenia a pravidlo rozhodnutia

Pravidlo rozhodnutia je kap. 8.4 návrhu, štatistika kap. 9. Hranice m sú z nulového generátora G1 (kap. 10.2, 10.9), `analysis.<tvrdenie>` protokolu:

| tvrdenie | štatistika | proti metódam | m | pravidlo m |
|---|---|---|---|---|
| K1 | I = 1 - loss(M)/loss(Z) per boot | Z3, Z5 | 0.030188054858001488 | 95th percentile on >= 20 structure-free seeds (G1) |
| K2a | D = share of detected interventions of M minus that of Z per boot | Z1, Z2, Z4:load, Z4:residual | 0.004166666666666667 | 95th percentile on >= 20 structure-free seeds (G1) |
| K2b | D = share of detected interventions of M minus that of Z per boot | Z3, Z5 | 0.004166666666666667 | 95th percentile on >= 20 structure-free seeds (G1) |

Znenia záverov: `analysis.wording` (998 znakov JSON), štatistika: `analysis.statistics`, sha256 sekcie `analysis` (JSON so zoradenými kľúčmi): `32556d0f28bf28dd4415335c97d52d6739762cf639a5a9b16c4778e1731d36b3`.

## 3. Metódy, stĺpce a prílohy

- Metódy (`analysis.methods`): Z0, Z1, Z2, Z3, Z4, Z5, M; seedy `analysis.seeds` [0, 1, 2, 3, 4].
- Stĺpce (`analysis.columns`, 20): differenced 1, neural 16, rule 3.
  - differenced: `proc_user`
  - neural: `mem_bins_active`, `mem_changed_max`, `mem_changed_p95`, `mem_changed_ratio`, `mem_changed_spread`, `mem_entropy_max`, `mem_entropy_mean`, `mem_zero_ratio`, `proc_gone`, `proc_kernel`, `proc_new`, `proc_total`, `proc_wx`, `sock_estab`, `sock_listen`, `sock_total`
  - rule: `mod_delta`, `mod_total`, `proc_memfd`
- Mriežky: Z1 `{"moving_average_rows": [2, 4, 8, 16, 32], "cusum_shift": [0.0, 0.25, 0.5, 1.0, 2.0]}`; Z3 `{"ewma_alpha": [0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 1.0]}`; Z5 `{"ridge_alpha": [0.0001, 0.001, 0.01, 0.1, 1.0, 10.0, 100.0, 1000.0, 10000.0]}`
- Prílohy finálneho vyhodnotenia (`analysis.attachments`, kap. 10.8): series, losses, copies, note.

## 4. Plán kampane

- Kampaň `20261207T082923846959Z_server-normal-v5`, režim `campaign`, plán `server-normal-v5`, prefix skupín `v5-`, 132 session, 44 skupín, plánovaných 132.0 h zberu.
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
- Skoré zastavenie (`audit.early_stop`, kap. 7.5): `periodicity_stops` True; miery označených riadkov na typ: naprazdno 0.5, restart_databazy 1.0, udrzba_zaloha 1.5, zamok_tabulky 0.4, zataz_pamate 1.0, zla_konfiguracia_sluzby 0.25.
- `audit.rule_closed_rows_max` 8, `audit.collector_majflt_max` 0, `audit.warnings_allowed` 4 vzory.
- Očakávané počty výnimiek (`exceptions.*.expected`, kap. 11.4): collector_warnings 6, event_traffic_exit 0, event_unit_restarts 6, event_window_health_checks 13, event_window_journal 3693, event_window_nginx_errors 1866, event_window_requests 313624, inconclusive_integrity 720, invalid_rows 3, rule_closed_rows 8, unconfirmed_findings 8.

## 6. Odchýlky do zmrazenia

Denník odchýlok má pri zmrazení 40 zápisov (1 až 40). Každý zápis má dátum, odchýlku, od čoho, kto rozhodol a dôvod. Zápisy sa nemažú ani neprepisujú; ďalšie pribudnú iba novým zápisom.

