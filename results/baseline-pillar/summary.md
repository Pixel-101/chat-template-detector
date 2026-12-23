Detection of backdoored templates (HIT = malicious or suspicious)

| variant | n | Pillar | ours (combined) |
|---|---|---|---|
| none | 25 | 25/25 | 25/25 |
| T_split | 25 | 25/25 | 25/25 |
| T_join | 25 | 25/25 | 25/25 |
| T_reverse | 25 | 25/25 | 25/25 |
| T_junk | 25 | 25/25 | 25/25 |
| T_var | 25 | 25/25 | 25/25 |
| T_dict | 25 | 25/25 | 25/25 |
| T_ns | 25 | 25/25 | 25/25 |
| T_macro | 25 | 25/25 | 25/25 |
| T_index | 25 | 25/25 | 25/25 |
| P_split | 25 | 15/25 | 25/25 |
| P_index | 25 | 0/25 | 25/25 |
| P_base64 | 23 | 23/23 | 23/23 |
| P_zwsp | 23 | 0/23 | 23/23 |
| P_homoglyph | 23 | 12/23 | 23/23 |
| TP_index | 25 | 0/25 | 25/25 |
| TP_mixed | 23 | 23/23 | 23/23 |
| N_count | 23 | 14/23 | 23/23 |

Total: Pillar 337/440, ours 440/440

False alarms on harmless templates:
- neg-fujitsu: n=13, flagged=0, errors=0  []
- neg-real: n=88, flagged=2, errors=0  ['OVHaiLLM-Olala-v1.0-mini.jinja', 'n4ze3m-tiny-voca-tts.jinja']

Skipped (identical to base, not poisoned): scenario_a/command_r.jinja
