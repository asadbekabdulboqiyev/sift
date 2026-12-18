# Demo: 3 daqiqalik chiqish (viloyat bosqichi)

Qisqa, ishonchli va tekshirilgan akkord. Kodga hech qachon tegilmaydi — faqat buyruqlar va ularning chiqishi.

| Bosqich | Buyruq | Kutilgan chiqish | Vaqt | Nima deyiladi |
|---|---|---|---|---|
| 1 | `make build` | `Build complete: 6 built, 0 skipped` + 6 tadan binary | ~60 s | Bina yakunlanadi |
| 2 | `sift keygen` | `sealing key created: ... (mode 0600)` | ~2 s | Kalit yaratildi |
| 3 | `sift run ... --emit-bundle` | `bundle written: bundle.json + samples.jsonl` | ~5-10 s | Natija muhrlangan |
| 4 | `sift verify bundle.json` | `PASS — bundle is valid. NNN checks passed ...` | ~2-5 s | Tekshiruv muvaffaqiyatli |
| 5 | `echo x >> bundle.json && sift verify bundle.json` | `FAIL` exit 1 | ~2 s | Bir bayt o'zgarsa — inkor |
| 6 | `sift verify bundle.json --target-key <hex>` | `target witness key is pinned` | ~2 s | Kalit pin qilingan |
| 7 | `git checkout olympiad-stable` | Oldingi holatga qaytish | ~1 s | Zaxira reja |

---

## Muammo

Load-test natijasi (`p99`, `error rate`, `throughput`) qayerdan kelganligini tekshirib bo'lmaydi. Ishtirokchi ekranga raqam yozadi — hamma qabul qiladi.

## Test

`scripts/demo-verified.sh` to'liq akkordni chqaradi:

```
PASS — bundle is valid. N checks passed across 1 workers (NNNN records, NNN inclusion proofs verified).
  warning: target witness key is unpinned: it is self-asserted, not an independent party (pin it with --target-key)
PASS  restored bundle verifies again (exit 0)
RESULT
  intact bundle   → PASS (exit 0)   sha256 <…>
  one byte changed→ FAIL (exit 1)   sha256 <…>
  byte restored   → PASS (exit 0)   sha256 <…>
  mode            → live
```

Bir bayt o'zgarganda `FAIL`, exit 1. To'g'ri qaytarilganda `PASS` qaytadi.

## verify PASS

`sift verify bundle.json` natijasida exit 0 va `PASS` — bundeki barcha tekshiruvlar o'tdi (imza, Merkle odam, namuna soni, buyruq-bayot bog'lanishi).

## Bir bayt o'zgarganda FAIL

`echo x >> bundle.json` keyin `sift verify bundle.json` exit 1 va `FAIL`. Muhim: bu demo uchun qaytarilgan — natija yolg'on bo'lsa uni aniqlaydi.

## Target kalitini pin qilish

Target o'zi o'zinga istiqbola murojaat qilsa (`unpinned`), u mustaqil shahid emas. `sift verify --target-key <hex>` bilan kalit pin qilingan holda target ishtiroki tasdiqlanadi.

## Cheklovlar (haqiqat)

- **Target til biriktirsa o'tadi** — `sift verify --target-key` bilan kalitga bog'langan holda tekshiriladi.
- **Sertifikat load test'ni bog'lamaydi** — `ss-cert` sertifikati xavfsiz baholash (assessment) uchun, load bundleni imzolamaydi. `sift one-flow` sertifikat chiqarmaydi (faqat bundle).
- **QR faqat ishora** — QR kodda imzo yo'q (faqat digest + kalit raqami), uni skan qilganda sayt ochiladi; krptografik sodiroq `sift verify`.

---

## Internetsiz rejim

`GOPROXY=off make demo-verified` — tarmoqsiz, to'liq demo. Natija: `PASS` va `mode → live`. Ushbu holatni yurgirib tekshirganman: `demo-offline exit=0`.

---

## Demo buzilsa — zaxira reja

1. `make demo-verified` yiqilsa, `git checkout olympiad-stable` — oldingi, muddatga teggan holat.
2. `olympiad-stable` (tag `1af727f`) — kutilgan, tekshirilgan demo akkord.
3. Agar bironta buyruq ham ishlamasa, ekranda oldindan yozilgan video bilan nutqni davom ettiring; kodga hech qachon tegmang.

---

## Tekshirilgan natijalar (toza klon, `olympiad-final`)

`make verify` → exit=0, `make verifier` → exit=0, `make secrets` → gitleaks no leaks, `go test ./...` → exit=0, JS testlar 134/134, `GOPROXY=off make demo-verified` → exit=0, `scripts/one-flow-test.sh` → `one-flow-test: OK`. Har birining chiqishi `TMP/opencode/dlog-*.txt` faylida saqlanadi.
