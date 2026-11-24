# Şifre Kasası

Python ve Tkinter ile yazılmış, şifrelerini **AES-256-GCM** ile şifreleyen ve anahtarı ana paroladan **Argon2id** ile türeten masaüstü parola yöneticisi.



## Özellikler

- Tek bir ana parolayla açılan şifreli kasa
- Kayıt ekleme, düzenleme, silme ve arama
- Güçlü rastgele şifre üretici (`secrets` modülü) ve şifre gücü göstergesi
- Kopyalanan şifre **30 saniye** sonra panodan otomatik silinir
- **5 dakika** işlem yapılmazsa kasa otomatik kilitlenir
- Ana parolayı değiştirme (tüm kayıtlar yeni anahtarla yeniden şifrelenir)
- Diskte hiçbir şey düz metin olarak durmaz: site adları bile şifrelidir

## Kurulum

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/odmrsec/sifre-kasasi.git
cd sifre-kasasi
python -m venv venv
# Windows: venv\Scripts\activate    |    Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
```

> Linux'ta Tkinter ayrı bir paket olabilir: `sudo apt install python3-tk`

## Kullanım

```bash
python main.py                    # Kasa: ~/.sifre_kasasi/vault.db
python main.py --vault deneme.db  # Farklı bir kasa dosyasıyla dene
```

İlk açılışta ana parolanı belirlersin. **Ana parolayı unutursan kasa kurtarılamaz**; bu, tasarımın bilinçli bir sonucudur.

## Nasıl çalışır?

```
Ana parola ──► Argon2id (salt + 64 MiB bellek) ──► 256 bit anahtar
                                                      │
Kayıt (JSON) ──► AES-256-GCM (rastgele nonce) ◄───────┘
                      │
                      ▼
           SQLite: nonce + şifreli metin
```

1. **Anahtar türetme:** Ana parola, rastgele bir salt ile birlikte Argon2id'den geçirilir. Argon2id bilerek yavaş ve bellek yoğun çalışır; bu da kaba kuvvet saldırılarını çok pahalı hâle getirir.
2. **Şifreleme:** Her kayıt AES-256-GCM ile, her seferinde yeni bir rastgele nonce kullanılarak şifrelenir. GCM, veri değiştirilirse bunu tespit eder.
3. **Parola doğrulama:** Ana parola ya da hash'i saklanmaz. Bilinen bir metin şifrelenip saklanır; açılışta bu metin çözülebiliyorsa parola doğrudur.
4. **Satır bağlama:** Her kayıt, ek doğrulanmış veri (AAD) olarak kendi satır numarasına bağlanır. Böylece şifreli satırların yerini değiştirme saldırısı fark edilir.

Diske yazılanlar yalnızca salt, Argon2 parametreleri, doğrulayıcı ve şifreli kayıtlardır.

## Proje yapısı

```
sifre-kasasi/
├── main.py              # Giriş noktası (komut satırı argümanları)
├── vault/               # Çekirdek mantık (arayüzden bağımsız)
│   ├── crypto.py        # Argon2id anahtar türetme + AES-GCM
│   ├── storage.py       # SQLite kasa, kayıt ekleme/okuma/güncelleme/silme
│   └── generator.py     # Şifre üretici ve güç ölçer
├── gui/
│   └── app.py           # Tkinter arayüzü
├── tests/
│   └── test_vault.py    # pytest testleri
└── .github/workflows/
    └── tests.yml        # Her push'ta testleri çalıştıran GitHub Actions
```

## Testler

```bash
pip install -r requirements-dev.txt
pytest -v
```

Testler; şifreleme/çözme, yanlış parola, veri değiştirme tespiti, satır yer değiştirme saldırısı, diskte düz metin kalmaması ve ana parola değişimini kapsar.

## Bilinen sınırlamalar

- Python, bellekteki anahtarı güvenli biçimde silmeye izin vermez; kasa kilitlendiğinde referans bırakılır ama veri bir süre bellekte kalabilir.
- Bu bir öğrenme projesidir ve bağımsız bir güvenlik denetiminden geçmemiştir. Gerçek şifrelerin için Bitwarden veya KeePassXC gibi denetlenmiş araçları kullan.
