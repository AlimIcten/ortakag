# Katkı Rehberi / Contributing

Katkıda bulunmak istediğiniz için teşekkürler! Lütfen [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) kurallarına uyun.

```bash
python3 -m compileall -q ortakag tests
python3 -m unittest discover -s tests -v
```

- `main` dalından yeni dal açın (`feat/...`, `fix/...`, `docs/...`).
- Davranış değişiklikleri için `tests/` altına birim testi ekleyin.
- Ağ loglarını paylaşırken SSID/MAC gibi kişisel bilgileri temizleyin.
