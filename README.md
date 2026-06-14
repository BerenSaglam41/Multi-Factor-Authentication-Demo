# MFA Demo Projesi

Bu proje, çok faktörlü kimlik doğrulama (MFA) ve güvenlik farkındalığı konularını anlatmak için hazırlanmış bir eğitim/demo uygulamasıdır.

## Amaç

- Kullanıcı adı + parola doğrulama sürecini göstermek
- SMS veya Authenticator TOTP gibi ikinci faktör yöntemlerini simüle etmek
- Biometrik/passkey destekli MFA akışlarını sunmak
- Saldırı hikayeleri ve çalınan kimlik bilgileri senaryolarıyla MFA gerekliliğini açıklamak
- Brute force ve zayıf parola risklerini uygulamalı göstermek

## İçerik

- `app.py`: Flask tabanlı web uygulaması. Temel giriş, portal, MFA kurulum ve saldırı simülasyonları içerir.
- `mfa_demo.py`: Komut satırı üzerinden basit bir MFA demo akışı sunar.
- `brute_force.py`: `basic_login` sayfasına karşı brute force denemelerini simüle eden araç.
- `templates/`: Uygulamanın HTML şablonları.
- `static/`: Stil ve statik içerikler.

## Özellikler

- `basic_login`, `portal_login`, `portal_mfa` gibi farklı oturum açma senaryoları
- SMS kodu, TOTP/QR kodu ve passkey/Touch ID destekli MFA yolları
- `attack_story` ve `stolen_data` sayfaları ile güvenlik açığı senaryoları
- Kullanıcı güvenlik özetleri ve MFA öneri skorlaması

## Başlarken

1. Sanal ortam oluşturun ve etkinleştirin:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

2. Bağımlılıkları yükleyin:

```bash
pip install -r requirements.txt
```

3. Uygulamayı çalıştırın:

```bash
python app.py
```

4. Tarayıcıyı açın:

```text
http://127.0.0.1:5001
```

## Kullanım

- Demo portal kullanıcısı:
  - `demo@mfa-secure.local`
  - `DemoPass123!`
- Brute force demo kullanıcı adı: `brute_demo`
- `mfa_demo.py` ile komut satırı üzerinden MFA kodu simülasyonu da yapılabilir.

## Ekran Görüntüleri

Aşağıdaki örnek ekran görüntüleri, uygulamanın temel akışlarını gösterir:

1. **Ana sayfa**: MFA demo senaryolarını seçebileceğiniz başlangıç ekranı.

![Ana sayfa](screenshots/home.png)

2. **Kayıt formu**: Yeni bir kullanıcı oluşturmak için kayıt ekranı.

![Kayıt formu](screenshots/register.png)

3. **Basic Login**: Temel kullanıcı adı + parola giriş ekranı.

![Basic Login](screenshots/basic_login.png)

4. **Portal / SMS 2FA**: SMS kodu ile doğrulama yapan portal ekranı.

![Portal SMS 2FA](screenshots/portal.png)

5. **QR / TOTP kurulumu**: Authenticator uygulamasıyla kullanılmak üzere QR üreten sayfa.

![QR / TOTP](screenshots/qr_setup.png)

## Notlar

Bu proje eğitim amaçlıdır. Gerçek bir uygulamada kesinlikle sabit `secret_key`, demo parolalar veya açık kaydedilmiş kimlik bilgileri kullanılmamalıdır.
