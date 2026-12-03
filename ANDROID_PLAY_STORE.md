# IPON AI — Android ve Google Play hazırlığı

## Şu anki Android yaklaşımı

Capacitor tabanlı Android istemcisi, IPON AI web uygulamasını uygulama penceresinde açar. Yapay zekâ işlemleri mevcut IPON sunucusuna bağlanır; bu nedenle internet gerekir. Bu ilk paket yerel/offline bir yapay zekâ değildir.

## Test APK'sı

GitHub → Actions → IPON AI Android Build → son başarılı çalıştırma → Artifacts → ipon-ai-android-debug.

Bu debug APK yalnızca test içindir; Google Play'e yüklenemez.

## Google Play yayını için gerekenler

1. Uygulamanın gerçek cihazlarda test edilmesi: giriş, sohbet, ses/mikrofon izinleri, dosya/görsel yükleme, geri tuşu, bağlantı hatası ve oturum davranışı.
2. Uygulama adı, açıklama, ikon, telefon/tablet ekran görüntüleri ve gizlilik politikası.
3. Android App Bundle (AAB) release derlemesi.
4. Güvenli biçimde oluşturulmuş ve saklanan upload keystore; imzalama parolaları GitHub Actions Secrets içinde tutulmalı. Keystore veya parolalar repoya eklenmemeli.
5. Google Play Console geliştirici hesabı, doğrulama ve Play'in uygulama içeriği / veri güvenliği formları.
6. Play Console'un test ve inceleme süreçlerinin tamamlanması.

## Güvenlik ve yayın notları

- Bu istemci bir web hizmetine bağlanır; API anahtarları Android uygulamasına gömülmez.
- Bu ilk CI iş akışı yalnızca test APK'sı üretir. İmzalı AAB ve Play Store yayını henüz etkin değildir.
- Uygulama kimliği com.iponai.app olarak seçildi. Play'e ilk yüklemeden önce kalıcılaştırılmalıdır.
- Gizlilik politikası ve veri güvenliği beyanları, uygulamanın gerçekten topladığı/verdiği verilere göre hazırlanmalıdır; tahmin edilmemelidir.
