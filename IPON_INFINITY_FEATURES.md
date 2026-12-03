# IPON INFINITY — Özellik uygulama durumu

Bu belge, ürün hedeflerini çalışan koddan ayırır. Bir modülün burada listelenmesi tek başına tamamlandığı anlamına gelmez.

## Kullanıcıya sunulan ana sistemler

| Modül | Mevcut uygulama | Sınırlar / sonraki iş |
|---|---|---|
| IPON AUTOPILOT | `POST /api/autopilot/plan` hedefi en fazla 10 göreve böler ve görevleri onay bekleyen kuyruğa kaydeder. | Görevler otomatik olarak dış dünyada çalıştırılmaz. Onay ekranı ve güvenli yürütücü sonraki aşamadır. |
| IPON MEMORY 2.0 | `/api/memory` listeleme, ekleme, silme; `PUT /api/memory/:id` ile düzenleme. Kayıtlar hesap kimliğiyle ayrılır. | Arama, kategori filtreleri, dışa aktarma ve kullanıcıya açık saklama kontrolleri arayüzde tamamlanmalı. |
| IPON STUDIO | Mevcut Visual Studio paneli 2D görsel ve 3D model üretim uçlarına bağlı. | Sağlayıcı erişimi, kota, hata durumları ve çıktı geçmişi iyileştirilmeli. |
| IPON LAB | INFINITY/OMNIVERSE modüllerinde LAB ve görev/çıktı kayıt altyapısı bulunuyor. | Tekrarlanabilir deney şablonları, ölçüm ve karşılaştırma ekranı eklenmeli. |
| IPON SWARM 2.0 | BRAIN sekiz uzmana kadar paralel analiz, çapraz hakem ve sentez yapıyor. | Uzman roller aynı temel model çağrı altyapısını kullanır; ayrı model oldukları iddia edilmez. Zaman aşımı ve bütçe yönetimi geliştirilmeli. |
| IPON WORLD | INFINITY modül kataloğunda WORLD/EARTH/CIVILIZATION sistemleri ve dünya taslağı/artifact türleri bulunuyor. | Etkileşimli dünya editörü ve paylaşım izinleri henüz ayrı bir ürün akışı olarak tamamlanmadı. |

## API notları

### Autopilot planı
- Kimlik doğrulaması: kullanıcı Bearer oturumu.
- İstek: `{ "goal": "..." }` (8–3000 karakter).
- Yanıt: özet, oluşturulan görevler ve `approvalRequired: true`.
- Her görev `queued` ve `requires_approval = true` olarak saklanır.
- Plan oluşturmak, görevi çalıştırmak veya harici bir işlem yapmak değildir.

### Memory 2.0 düzenleme
- `PUT /api/memory/:id`
- İstek: `{ "category": "...", "content": "..." }`
- Yalnızca oturum sahibinin kendi kaydı güncellenebilir.

## Test ve dağıtım durumu

Bu commit kaynak koduna eklendi. Render dağıtımı ve canlı API testi ayrıca doğrulanmalıdır. Harici sağlayıcı anahtarları sunucu ortam değişkenlerinde kalmalıdır; tarayıcı koduna gizli anahtar eklenmemelidir.
