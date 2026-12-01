# Siber Güvenlik Olay Yönetim Sistemi (Cyber Security Incident Management System)

**Ekip Adı:** MUT-CyberSec  
**Ders:** Hitit Üniversitesi — Bilgisayar Mühendisliği Bölümü — Nesne Yönelimli Programlama (NYP)  
**Proje Konusu:** Bir kurumun bilişim varlıklarını, bu varlıklardaki güvenlik zafiyetlerini ve siber güvenlik olaylarının önceliklendirme ile yaşam döngüsü süreçlerini simülasyon ortamında nesne yönelimli programlama prensipleriyle takip eden yönetim sistemi.

---

## Ekip Üyeleri ve Modül Dağılımı

* **Ulaş Çepni** — **Modül 1: Varlık Yönetim Modülü (`asset`)** → `app/modules/module_1`
* **Mete Argun** — **Modül 2: Zafiyet Yönetim Modülü (`vulnerability`)** → `app/modules/module_2`
* **Tunahan Çelik** — **Modül 3: Olay Yönetim Modülü (`incident`)** → `app/modules/module_3`

---

## Modüller Arası Entegrasyon Senaryosu (`main.py`)

Ekibimiz 3 kişilik olduğu için entegrasyon senaryosu seçilen 3 modül arasındaki ortak adımları uygular:
1. **Adım 1 (`asset`):** Kurum envanterine sunucu, iş istasyonu ve ağ cihazı varlıkları eklenir.
2. **Adım 2 (`vulnerability` → `asset`):** Envanterde kayıtlı varlıklar için zafiyet kaydı açılır; envanterde bulunmayan bir varlığa zafiyet kaydı açılması engellenir.
3. **Adım 3 (`incident` → `asset`):** İlgili varlık üzerinde oluşan güvenlik olayı kaydedilir ve olayın önceliği, varlığın kritiklik düzeyine (`low`, `medium`, `high`) göre hesaplanır.

---

## Bağımlılıklar ve Kurulum

* **Python Sürümü:** Python 3.10 veya üzeri
* **Ek Kütüphaneler:** Proje yalnızca Python standart kütüphanelerini (`abc`, `datetime`, `json`, `unittest` vb.) kullanmaktadır. Harici bir kütüphane kurulumu gerekmemektedir.

Projeyi yerel bilgisayarınıza indirmek için:
```bash
git clone [https://github.com/ulasceep/HititUniNYPProject-MUT-CyberSecurity.git](https://github.com/ulasceep/HititUniNYPProject-MUT-CyberSecurity.git)
cd HititUniNYPProject-MUT-CyberSecurity