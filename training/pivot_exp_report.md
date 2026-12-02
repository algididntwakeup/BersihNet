# Experiment #1 Report: Anti-Duplicate Discovery Methods

Compared against `t0` baseline (`466` normalized URLs / `449` hosts).

| Experiment Method | N | Novel vs t0 | Live Clear Illegal | CF / Bot Wall | Dead / Error | In TrustPositif (Among Illegal) | **Net Novel + Clean + Live** |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1A. Long-Tail Niche (SV388/Pay4D/Toto/Parlay) | 80 | 80 (100.0%) | 49 (61.2%) | 4 (5.0%) | 0 (0.0%) | 0 (0.0%) | **49 (61.2%)** |
| 1B. Infra Pivot (Non-CDN IP + Asset Hash) | 60 | 54 (90.0%) | 31 (51.7%) | 0 (0.0%) | 2 (3.3%) | 0 (0.0%) | **30 (50.0%)** |
| 1C. Depth-2 Mirror & Shortlink Crawler | 80 | 80 (100.0%) | 70 (87.5%) | 0 (0.0%) | 2 (2.5%) | 0 (0.0%) | **70 (87.5%)** |

## 1B Breakdown (IP Pivot vs Asset Hash Pivot)

| Sub-method | N | Novel vs t0 | Clear Illegal | Net Novel + Clean + Live |
|---|---:|---:|---:|---:|
| `ip_pivot` | 0 | 0 (0.0%) | 0 (0.0%) | **0 (0.0%)** |
| `hash_pivot` | 60 | 54 (90.0%) | 31 (51.7%) | **30 (50.0%)** |

## Concrete Sample Discoveries (Novel + Clean + Live)

### 1A. Long-Tail Niche (SV388/Pay4D/Toto/Parlay)
- `terms-and-conditions-wr.pages.dev` (`urlscan_longtail`, via `page.title:"sv388" OR page.title:"ws168" OR page.title:"sabu`) — HTTP 200 — `WARRIORBET88 Agen Sv388 Daftar Situs Agen Judi Sabung Ayam Online`
- `royalirishregiment.co.uk` (`urlscan_longtail`, via `page.title:"sv388" OR page.title:"ws168" OR page.title:"sabu`) — HTTP 200 — `TERONG123 Server Stabil 24 Jam Nonstop, Main Wala Meron Lancar`
- `ws168-bonus-5x-win.pages.dev/olahraga-sepeda` (`urlscan_longtail`, via `page.title:"sv388" OR page.title:"ws168" OR page.title:"sabu`) — HTTP 200 — `WS168 ™ Daftar Win Streak Judi Sabung Ayam Wala Meron`
- `ws168-bonus-5x-win.pages.dev/shop-Cokelat-Camilan-Permen` (`urlscan_longtail`, via `page.title:"sv388" OR page.title:"ws168" OR page.title:"sabu`) — HTTP 200 — `WS168 ™ Daftar Win Streak Judi Sabung Ayam Wala Meron`

### 1B. Infra Pivot (Non-CDN IP + Asset Hash)
- `donutpapi.com` (`hash_pivot`, via `hash:30ac72b3a078 <- recipebypatricia.com`) — HTTP 200 — `Slot Demo Online: Pragmatic Play Akun Demo Slot Gacor & PG Soft R`
- `rusia-olx-ddream.pages.dev` (`hash_pivot`, via `hash:6df892524897 <- nyam.mypure.delivery`) — HTTP 200 — `OLXTOTO : Link Situs Slot Gacor Malam Ini Akses Resmi Bandar Toge`
- `portal17.gesa-ingenieure.com` (`hash_pivot`, via `hash:d4232d3b14e5 <- nyam.mypure.delivery`) — HTTP 200 — `SAKAUTOTO | Link Akses GESA Proyek Toto Gacor 4D Serta Situs Slot`
- `continentalimportscars.com` (`hash_pivot`, via `hash:3f0af11a5dae <- itsjoelfarias.com`) — HTTP 200 — `SLOT777 | Situs Slot Gacor KANGTOTO Slot Online Resmi Terpercaya `

### 1C. Depth-2 Mirror & Shortlink Crawler
- `1bekasibet.fit/desktop/slots/pragmatic` (`depth2_crawl`, via `https://t2m.io/manyao`) — HTTP 200 — `BEKASIBET: Rekomendasi Link Daftar Slot Murah Akses Ekslusif Vip `
- `1bekasibet.fit/desktop/slots/jili` (`depth2_crawl`, via `https://t2m.io/manyao`) — HTTP 200 — `BEKASIBET: Rekomendasi Link Daftar Slot Murah Akses Ekslusif Vip `
- `1bekasibet.fit/desktop/slots/pgsoft` (`depth2_crawl`, via `https://t2m.io/manyao`) — HTTP 200 — `BEKASIBET: Rekomendasi Link Daftar Slot Murah Akses Ekslusif Vip `
- `1bekasibet.fit/desktop/slots/slot88` (`depth2_crawl`, via `https://t2m.io/manyao`) — HTTP 200 — `BEKASIBET: Rekomendasi Link Daftar Slot Murah Akses Ekslusif Vip `
