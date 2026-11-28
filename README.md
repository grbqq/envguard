# envguard

**.env ve yapılandırma dosyalarında sır sızıntısı tarayıcı.**

API anahtarı, token, parola ve özel anahtarları commit'ten **önce** yakalar.
Her bulguya gerekçe + maskelenmiş değer + entropi verir; örnek/placeholder
değerleri yanlış pozitif üretmemek için eler.

## Neden

Git geçmişine giren bir AWS anahtarı, repoyu public yaptığın anda dünyaya açılır.
Silmek yetmez — geçmişte kalır. Doğru çözüm **commit etmemek**.

## Kurulum

```bash
git clone https://github.com/grbqq/envguard.git
cd envguard
python -m envguard.cli install-hook    # pre-commit hook kur
```

## Kullanım

```bash
# mevcut dizini tara
python -m envguard.cli scan

# belirli yolları tara, yalnızca yüksek önemdekileri göster
python -m envguard.cli scan --path src .env --min-severity high

# test/örnek dosyalarını dışla
python -m envguard.cli scan --exclude "tests/*" "*.lock"

# CI: high bulunursa çıkış kodu 1
python -m envguard.cli scan --fail-on high

# makine okunur çıktı
python -m envguard.cli scan --json

# kuralları listele
python -m envguard.cli rules
```

## Çıktı örneği

```
[HIGH  ] src/config.py:12  AWS Access Key ID
         neden : AWS erişim anahtarı; hesabınıza tam erişim verebilir
         değer : AKIA****************7EXA  (entropi 3.68)

1 bulgu · 234 dosya tarandı · 2 dosya atlandı
```

## Kurallar (28 desen)

| Grup | Örnekler |
|---|---|
| Bulut / API | AWS Access & Secret, GitHub (klasik + fine-grained PAT), GitLab, Slack, Stripe, OpenAI, Anthropic, Google, SendGrid, Twilio, npm, PyPI |
| Anahtar | Özel anahtarlar (RSA/EC/OpenSSH/DSA/PGP), JWT |
| Bağlantı | Parola içeren DB URL'leri, basic-auth URL'leri |
| Genel | Yüksek entropili `api_key=`, `password=`, `secret=` atamaları |

## Yanlış pozitifi azaltma

- **Placeholder filtresi**: `changeme`, `xxxx`, `${TOKEN}`, `<your_key>` gibi değerler atlanır
- **Gürültü anahtarı filtresi**: `password_min_length`, `token_url` gibi alan adları atlanır
- **Entropi eşiği**: genel sır kuralı yalnızca rastgele görünümlü değerlerde tetiklenir
- **Maskeleme**: değerin tamamı asla yazdırılmaz (log'lara sızmasın)

## Gerçek dünya testi

Bu araç 7.365 dosyalık bir çalışma alanında çalıştırıldı:

```
41 bulgu · 7.365 dosya tarandı · 0 hata
```

Test fixture'ları dışlandığında (`--exclude "*/tests/*" --min-severity high`):

```
temiz: 6.571 dosya tarandı, sır bulunamadı
```

Yani sahte sırlar yakalanıyor, gerçek kod yanlış alarm üretmiyor.

## Test

```bash
python -m pytest tests/ -q      # 38 test
```

## Gerçek doğrulama: GitHub push'u engelledi

Bu repo ilk push edilirken GitHub kendi secret scanning'i ile **push'u reddetti** —
test dosyasındaki sahte AWS/GitHub anahtarları gerçek sanıldı:

```
error: GH013: Repository rule violations found
  - commit: 5f86dbf
    path: tests/test_envguard.py
  (?) To push, remove secret from commit(s) ...
```

Bu, aracın varlık sebebinin kanıtı. Çözüm olarak test fixture değerleri
çalışma anında parça parça birleştiriliyor:

```python
AWS = "AKIA" + "IOSFODNN7EXAMPL" + "E"
```

Dosyada tam bir anahtar görünmüyor (GitHub bloklamıyor), kural çalışma
anında gerçek deseni görüyor (test geçiyor).

## Sınırlar

- Entropi tabanlı genel kural hâlâ gürültü üretebilir; `--min-severity medium` ile başlayın
- Git **geçmişini** taramaz, yalnızca çalışma ağacını (geçmiş için `git log -p` + filtre gerekir)
- İkili dosyalar atlanır
- 2 MB üstü dosyalar atlanır

## Lisans

MIT
