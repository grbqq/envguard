"""envguard — .env ve yapılandırma dosyalarında sır sızıntısı tarayıcı.

Git'e commit edilmiş API anahtarları, parolalar, tokenlar sık görülen bir
güvenlik hatasıdır. envguard bunları YÜKSEK GÜVENLE yakalar ve düşük
yanlış-pozitifle çalışır: her bulguya gerekçe ve maskelenmiş değer verir.

Amaç: pre-commit hook olarak çalışıp sızıntıyı commit'ten ÖNCE durdurmak.
"""

__version__ = "0.1.0"
