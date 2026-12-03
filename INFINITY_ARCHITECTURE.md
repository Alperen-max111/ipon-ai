# IPON AI INFINITY — Sistem Mimarisi

Bu belge ürün hedefini ve gerçek uygulama aşamalarını ayırır. Bir modül bu belgede yazıyor diye tamamlanmış sayılmaz.

## Ana hedef

IPON AI; tek bir sohbet modelinden ziyade uzman ajanları, araçları, hafızayı, üretim sistemlerini ve istemci uygulamalarını koordine eden bir yapay zekâ platformu olacak.

## Çekirdek mimari

1. **INFINITY CORE** — İstek yönlendirme, model seçimi, görev bütçesi, güvenlik ve sonuç birleştirme.
2. **SWARM** — Uzman ajan havuzu; paralel görev dağıtımı, bağımsız raporlar, çapraz eleştiri ve sentez. İlk uygulama sekiz uzman rolüyle başlar. Bu roller ayrı temel modeller oldukları anlamına gelmez.
3. **AUTONOMOUS** — Büyük görevleri küçük adımlara ayırma, planı izleme, sonuç kontrolü ve gerektiğinde yeniden deneme. Dış dünyada işlem yapmadan önce izin ve onay kapıları.
4. **NEURAL MEMORY** — Kullanıcı izinleriyle kalıcı bilgi, sohbet bağlamı, kaynak ve zaman bilgisi, düzeltilebilir hafıza.
5. **ORACLE / VERIFICATION** — İddiaları sınıflandırma, kaynak gereksinimi belirleme, çelişki ve belirsizlik raporu. Kaynak yoksa doğrulandı iddiası yok.
6. **NEXUS** — Ajanlar, görevler, dosyalar ve modüller arasında olay tabanlı koordinasyon.
7. **DEV ENGINE / FACTORY** — Kod üretimi, test, hata analizi, dosya ve uygulama taslakları. Üretilen kod test edilmeden güvenli/çalışır diye sunulmaz.
8. **MULTIVERSE STUDIO** — Görsel, ses, müzik, video ve 3B üretim sağlayıcılarına güvenli adaptörler.
9. **WORLD / KNOWLEDGE** — İzinli bilgi kaynakları, indeksleme, arama ve kaynak gösterme.
10. **LAB / EVOLUTION** — Kontrollü deneyler, kalite ölçümü, geriye dönük testler ve sürüm karşılaştırmaları.
11. **COMMAND / APPROVAL** — Hassas veya geri döndürülemez eylemlerde kullanıcı onayı, kayıt ve iptal mekanizması.
12. **IPON OS** — Aynı hesaba bağlanan web, kurulabilir PWA, Windows masaüstü istemcisi ve Android istemcisi.

## Ölçekleme ilkeleri

- 100 milyon ayrı model çalıştırmak hedef mimari değildir. Çok sayıda mantıksal uzman rolü, iş kuyruğu ve sınırlı sayıda gerçek model çağrısıyla ölçeklenir.
- Her görev için ajan sayısı ve eşzamanlılık sınırı bütçeye göre belirlenir.
- Aynı soruya farklı ajanların cevap vermesi otomatik olarak doğruluk garantisi sağlamaz; bağımsız kontrol ve kaynak doğrulaması gerekir.
- Zaman aşımı, tekrar deneme, hız sınırı, maliyet sınırı ve sağlayıcı kesintisi yönetimi zorunludur.
- Kullanıcı verileri kullanıcılar arasında karıştırılmaz; hafıza açık rıza ve silme/retention kontrollerine bağlıdır.
- Ajanlar kendi başlarına güvenilmeyen talimatları izleyemez; araç erişimleri izin listeleriyle sınırlandırılır.

## Uygulama aşamaları

### Aşama 1 — Çalışan temel
- Mevcut sohbet, kullanıcı hesabı ve veri tabanı.
- Sekiz rolü paralel çalıştıran SWARM prototipi.
- Çapraz hakem ve son sentez.
- Kurulabilir PWA kabuğu ve uygulama ikonu.

### Aşama 2 — Güvenilir ajan altyapısı
- İş kuyruğu, eşzamanlılık ve maliyet sınırları.
- Ajan performans ölçümü ve hata toleransı.
- Çok turlu eleştiri; yalnızca kalite kazancı ölçülürse etkinleştirme.
- Kaynaklı doğrulama ve görev izleme ekranı.

### Aşama 3 — Üretim platformu
- Yetki kontrollü araç kullanımı ve onay sistemi.
- Dosya çalışma alanı, kod testleri ve proje çıktıları.
- Kullanıcı kontrollü hafıza ve bilgi tabanı.
- Görsel/ses/video sağlayıcı entegrasyonları.

### Aşama 4 — İndirilebilir istemciler
- PWA: desteklenen tarayıcılardan yüklenebilir.
- Windows: imzalı masaüstü paketleyicisi ve otomatik güncelleme.
- Android: imzalı APK/AAB ve mağaza dağıtım hazırlığı.
- İstemciler aynı güvenli sunucu API'sini kullanır; gizli anahtarlar uygulamanın içine gömülmez.

## Mevcut durum

- SWARM: sekiz uzman rolüne kadar paralel analiz, hakem incelemesi ve sentez prototipi eklendi.
- PWA: manifest, ikon ve service worker eklendi. AI istekleri için internet ve sunucu gereklidir.
- Windows EXE ve Android APK: henüz derlenmiş/dağıtılmış değildir.
- Bu listedeki diğer modüller hedef mimaridir; çalışan kodları ayrıca geliştirilip test edilmelidir.
