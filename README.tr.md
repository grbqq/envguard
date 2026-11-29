# envguard

**`.env` ve yapılandırma dosyalarındaki sırları commit'e girmeden yakalar — gerekçe, maskelenmiş değer, entropi ve gözden geçirdiğin yanlış pozitifleri susturma yolu ile.**

[![CI](https://github.com/grbqq/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/grbqq/envguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)

English: [README.md](README.md)

## Neden?

Git geçmişine giren bir AWS anahtarı, repoyu public yaptığın anda dünyaya açılır.
Sonradan silmek işe yaramaz: commit hâlâ onu taşır. Bir sırrı yakalamak için tek
iyi an **commit'in var olmadığı andır**.

Bu repo kendi kanıtı. İlk push edildiğinde GitHub reddetti:

```
error: GH013: Repository rule violations found
  - commit: 5f86dbf
    path: tests/test_envguard.py
  (?) To push, remove secret from commit(s) ...
```

GitHub'ın secret scanning'i, sahte AWS/GitHub test anahtarlarını gerçek sandı.
Bu tam olarak envguard'ın önlemek için yazıldığı hata — tek farkla: envguard
senin makinende, hiçbir şey dışarı çıkmadan çalışır.

### Önce / sonra

| envguard olmadan | envguard ile |
|---|---|
| Sır commit'lenir, push edilir, sızar | Commit yerelde durdurulur, sır dizüstünden çıkmaz |
| `grep -r "AKIA"` ve bolca dua | 21 kural, entropi puanı, placeholder/gürültü filtresi |
| Her commit'te her şeyi tara (yavaş) | Hook **yalnızca sahnelenen dosyaları** tarar (`git diff --cached`) |
| Gürültüden kapatılan araç | `.envguardignore` gözden geçirilen yanlış pozitifleri susturur — ve sayısını yine raporlar |

## Hızlı başlangıç

```bash
pip install .
envguard install-hook          # pre-commit hook: yalnızca sahnelenen dosyalar
envguard scan --fail-on high   # veya isteğe bağlı / CI'da çalıştır
```

`python -m envguard.cli ...` kullanımı aynen çalışmaya devam eder.

## Kullanım

```bash
# mevcut dizini tara
envguard scan

# belirli yolları tara, yalnızca yüksek önemdekileri göster
envguard scan --path src .env --min-severity high

# test/örnek dosyalarını dışla
envguard scan --exclude "tests/*" "*.lock"

# CI: high bulunursa çıkış kodu 1
envguard scan --fail-on high

# makine okunur çıktı
envguard scan --json

# yalnızca git'te sahnelenmiş dosyalar (pre-commit hook'un yaptığı)
envguard scan --staged

# kuralları listele
envguard rules
```

### Çıktı

```
[HIGH  ] src/config.py:1  AWS Access Key ID
         neden : AWS erişim anahtarı; hesabınıza tam erişim verebilir
         değer : AKIA************MPLE  (entropi 3.68)

1 bulgu · 5 dosya tarandı · 0 dosya atlandı
```

(Gerçek çıktı: beş dosya, bir sahte AWS anahtarı. Değer maskelenmiş — bu AWS
dokümantasyon örnek anahtarıdır, gerçek bir kimlik bilgisi değil.)

Değerler **her zaman maskelenir** — araç, önlediği sızıntının kendisi olamaz.

## Pre-commit hook yalnızca sahnelenen dosyaları tarar

Önceki sürümler hook'tan `scan --path .` çalıştırıyordu; bu her commit'te tüm
çalışma ağacını tarıyordu: hem yavaş hem de commit'e girmeyecek dosyaları
raporluyordu.

Hook artık şunu çalıştırır:

```bash
python -m envguard.cli scan --staged --fail-on high
```

`--staged` dosya listesini `git diff --cached --name-only --diff-filter=ACM` ile
çözer, yani:

- yalnızca indeksteki dosyalar taranır;
- silinen dosyalar yok sayılır (`--diff-filter=ACM` eklenen/kopyalanan/değişen
  dosyaları tutar);
- indeks boşsa hiçbir şey taranmadan çıkış kodu `0` olur.

Uçtan uca doğrulandı: sır sahnelendiğinde hook bulguyu yazdırıyor ve commit
reddediliyor (HEAD değişmiyor).

## Gözden geçirilmiş yanlış pozitifleri susturma: `.envguardignore`

Repo kökünde `.envguardignore` oluştur (veya `--ignore-file` ver):

```gitignore
# test fixture'ları bilerek sahte anahtar içerir
tests/fixtures/*.env

# tek bir satır
config/settings.py:12

# bu proje için anlamsız bir kural
rule:generic_secret

# gözden geçirdiğin maskelenmiş bir değer
pattern:AKIA****************
```

| Satır | Neyi susturur |
|---|---|
| `yol/glob` | eşleşen dosyalardaki tüm bulgular (yol veya dosya adı) |
| `yol/dosya.py:12` | yalnızca o satırdaki bulgular |
| `rule:<id veya ad>` | o kuralın tüm bulguları |
| `pattern:<glob>` | **maskelenmiş** değeri eşleşen bulgular |

Susturulan bulgular **atılmaz**: sayılır ve raporlanır.

```
temiz: 2 dosya tarandı, sır bulunamadı
1 bulgu .envguardignore ile susturuldu (.envguardignore)
```

`--no-ignore` dosyayı tamamen devre dışı bırakır (bir şeyin neden
susturulduğunu denetlerken kullanışlı).

## Kurallar (21)

| Grup | Örnekler |
|---|---|
| Bulut / API | AWS Access & Secret, GitHub (klasik + fine-grained PAT), GitLab, Slack, Stripe, OpenAI, Anthropic, Google, SendGrid, Twilio, npm, PyPI |
| Anahtar | Özel anahtarlar (RSA/EC/OpenSSH/DSA/PGP), JWT |
| Bağlantı | Parola içeren DB URL'leri, basic-auth URL'leri |
| Genel | Yüksek entropili `api_key=`, `password=`, `secret=` atamaları |

14 yüksek, 7 orta önem.

## Yanlış pozitifi azaltma

- **Placeholder filtresi**: `changeme`, `xxxx`, `${TOKEN}`, `<your_key>` gibi değerler atlanır
- **Gürültü anahtarı filtresi**: `password_min_length`, `token_url` gibi alan adları atlanır
- **Entropi eşiği**: genel sır kuralı yalnızca rastgele görünümlü değerlerde tetiklenir
- **Maskeleme**: değerin tamamı asla yazdırılmaz

## Gerçek dünya testi

**11.796 dosyalık** bir çalışma ağacında (bu aracın yaşadığı çalışma alanı),
test fixture'ları dışlanarak çalıştırıldı:

```
[HIGH  ] github-projeler/logmask/README.md:99  AWS Access Key ID
         değer : AKIA************MPLE  (entropi 3.68)

1 bulgu · 6.794 dosya tarandı · 817 dosya atlandı      (65 saniye)
```

Tek bulgu, başka bir deponun README'sinde birebir alıntılanan **AWS dokümantasyon
örnek anahtarıdır** (`…EXAMPLE`) — desen eşleşmesi gerçek, sızmış kimlik bilgisi
değil. Bu tam olarak `.envguardignore` dosyasının var olma sebebidir.

Bu deponun kendisi taranınca (test fixture'ları hariç):

```
temiz: 11 dosya tarandı, sır bulunamadı
```

## Testler

```bash
python -m pytest tests/ -q      # 51 test
```

Kural eşleştirme, entropi, maskeleme, placeholder/gürültü filtreleri, CLI,
`.envguardignore` ayrıştırma ve susturma, gerçek geçici bir git deposunda
`--staged` davranışı ve üretilen hook içeriği kapsanıyor.

> Test fixture'ları sahte anahtarları çalışma anında parça parça birleştirir
> (`"AKIA" + "IOSFODNN7EXAMPL" + "E"`). Tam anahtar kaynakta görünmez, böylece
> GitHub'ın secret scanning'i push'u engellemez — kural çalışma anında gerçek
> deseni görür. Yeni test eklerken bu yaklaşımı koru.

## Sınırlar

- Entropi tabanlı genel kural hâlâ gürültü üretebilir; `--min-severity medium` ile başlayın
- Git **geçmişini** taramaz, yalnızca çalışma ağacını / indeksi (geçmiş için
  `git log -p` + filtre veya ayrı bir geçmiş tarayıcı gerekir)
- İkili dosyalar atlanır
- 2 MB üstü dosyalar atlanır
- `.envguardignore` yollara ve maskelenmiş değerlere bakar, dosya içeriğine bakmaz
- Hook, `PATH`'te ilk bulduğu `python`'u çalıştırır; sanal ortam ağırlıklı
  kurulumlarda envguard'ı commit'lerde kullandığın aynı ortama kur

## Lisans

MIT
