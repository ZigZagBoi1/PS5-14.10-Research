# Probe Index

This repository groups probes by **type** (phase/subsystem). Each probe is an
experiment run against a console; its raw output lives under `details/` and the
reasoning lives under `findings/`. Dated captures use `<probe>_<YYYYMMDD>_<HHMMSS>`.

| Type (phase) | Probe files | Dates covered |
|---|---|---|
| [`hex-plus2-probes`](./hex-plus2-probes/) | 10 |  |
| [`phase10_untested_theories`](./phase10_untested_theories/) | 28 |  |
| [`phase11_network_attacks`](./phase11_network_attacks/) | 51 |  |
| [`phase12_kernel_analysis`](./phase12_kernel_analysis/) | 10 |  |
| [`phase12_kernel_dump`](./phase12_kernel_dump/) | 2 |  |
| [`phase13_52batch`](./phase13_52batch/) | 2 |  |
| [`phase13_53batch`](./phase13_53batch/) | 31 |  |
| [`phase13_webkit`](./phase13_webkit/) | 480 |  |
| [`phase14_cclosure_redirect`](./phase14_cclosure_redirect/) | 13 |  |
| [`phase14_final_push`](./phase14_final_push/) | 61 |  |
| [`phase14_kernel_read`](./phase14_kernel_read/) | 27 |  |
| [`phase14_rop`](./phase14_rop/) | 2 |  |
| [`phase15_jailbreak`](./phase15_jailbreak/) | 3 |  |
| [`phase15_native_sysent`](./phase15_native_sysent/) | 18 |  |
| [`phase16_kwrite`](./phase16_kwrite/) | 170 |  |
| [`phase16_thr_create_crash`](./phase16_thr_create_crash/) | 9 |  |
| [`phase17_new_vectors`](./phase17_new_vectors/) | 1810 |  |
| [`phase17_seg_hypothesis`](./phase17_seg_hypothesis/) | 2 |  |
| [`phase17_threading`](./phase17_threading/) | 1 |  |
| [`phase18_bsd_native`](./phase18_bsd_native/) | 18 |  |
| [`phase18_race_conditions`](./phase18_race_conditions/) | 2 |  |
| [`phase18_race_ingredients`](./phase18_race_ingredients/) | 1 |  |
| [`phase19_posixshm`](./phase19_posixshm/) | 4 |  |
| [`phase19_umtx_454`](./phase19_umtx_454/) | 25 |  |
| [`phase1_identity_layout`](./phase1_identity_layout/) | 8 |  |
| [`phase20_bsd_deep`](./phase20_bsd_deep/) | 6 |  |
| [`phase20_event_leak`](./phase20_event_leak/) | 5 |  |
| [`phase20_kaslr_oracle`](./phase20_kaslr_oracle/) | 7 |  |
| [`phase20_pup_device`](./phase20_pup_device/) | 1 |  |
| [`phase21_kernel_exploit`](./phase21_kernel_exploit/) | 31 |  |
| [`phase21_kernel_leak`](./phase21_kernel_leak/) | 131 |  |
| [`phase21_next_vectors`](./phase21_next_vectors/) | 50 |  |
| [`phase22_cve_hunt`](./phase22_cve_hunt/) | 75 |  |
| [`phase22_dem9n101`](./phase22_dem9n101/) | 8 |  |
| [`phase22_dem9n101_session4`](./phase22_dem9n101_session4/) | 4 |  |
| [`phase22_threaded_races`](./phase22_threaded_races/) | 113 |  |
| [`phase23_cve_2026`](./phase23_cve_2026/) | 45 |  |
| [`phase23_cve_reachability`](./phase23_cve_reachability/) | 5 |  |
| [`phase23_info_leak`](./phase23_info_leak/) | 11 |  |
| [`phase23_newvuln`](./phase23_newvuln/) | 24 |  |
| [`phase24_thread_rop`](./phase24_thread_rop/) | 14 |  |
| [`phase25_sys625_msr`](./phase25_sys625_msr/) | 7 |  |
| [`phase26_cve_vectors`](./phase26_cve_vectors/) | 1 |  |
| [`phase27_phys_memory`](./phase27_phys_memory/) | 112 |  |
| [`phase29_aio_race`](./phase29_aio_race/) | 7 |  |
| [`phase2_kernel_objects`](./phase2_kernel_objects/) | 20 |  |
| [`phase30_mapdirect_loader`](./phase30_mapdirect_loader/) | 63 |  |
| [`phase31_sony_leak`](./phase31_sony_leak/) | 1 |  |
| [`phase32_aio_race`](./phase32_aio_race/) | 74 |  |
| [`phase33_umtx_exploit`](./phase33_umtx_exploit/) | 1 |  |
| [`phase34_kread_survey`](./phase34_kread_survey/) | 2 |  |
| [`phase34_shm_race`](./phase34_shm_race/) | 54 |  |
| [`phase35_dead_end_reruns`](./phase35_dead_end_reruns/) | 68 |  |
| [`phase36_realargs`](./phase36_realargs/) | 208 |  |
| [`phase3_signals_codexec`](./phase3_signals_codexec/) | 12 |  |
| [`phase4_ipc_network`](./phase4_ipc_network/) | 9 |  |
| [`phase5_buffer_io`](./phase5_buffer_io/) | 11 |  |
| [`phase6_raw_packets`](./phase6_raw_packets/) | 7 |  |
| [`phase7_heap_exploitation`](./phase7_heap_exploitation/) | 32 |  |
| [`phase8_live_network`](./phase8_live_network/) | 4 |  |
| [`phase9_kaslr_defeat`](./phase9_kaslr_defeat/) | 23 |  |
| [`stages`](./stages/) | 1 |  |

> Totals: 3544 Lua, 97 JS, 402 HTML probe files across 62 types.
