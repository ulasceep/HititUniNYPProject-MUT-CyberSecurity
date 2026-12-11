# Siber Güvenlik Olay Yönetim Sistemi (MUT-CyberSecurity)

Hitit Üniversitesi Bilgisayar Mühendisliği **Nesne Yönelimli Programlama (NYP)** dersi kapsamında geliştirilen, üç modüllü entegre siber güvenlik varlık, zafiyet ve olay yönetim platformudur.

## Proje Ekibi ve Modül Dağılımı

| Ekip Üyesi | GitHub | Sorumlu Olduğu Modül |
| :--- | :--- | :--- |
| **Ulaş Çepni** | `ulasceep` | **Modül 1:** Varlık Yönetimi (`module_1`) ve Ana Entegrasyon (`main.py`) |
| **Metehan Argun** | `meteargunn` | **Modül 2:** Zafiyet Yönetimi (`module_2`) ve Entegrasyon Testleri |
| **Tunahan Çelik** | `tunahancelik19` | **Modül 3:** Güvenlik Olayı Yönetimi (`module_3`) ve Dokümantasyon |

## Mimari ve NYP Prensipleri

Her modül aynı katmanlı mimariyle tasarlanmıştır:
* **Soyutlama ve Kalıtım (`base.py` & `implementations.py`):** Temel soyut sınıflar (`AssetBase`, `VulnerabilityBase`, `IncidentBase`) ve bunlardan türetilen alt sınıflar (Sunucu, İş İstasyonu, Ağ Cihazı; Yazılım, Yapılandırma, Zayıf Parola Zafiyetleri; Malware, Phishing, Yetkisiz Erişim Olayları).
* **Kapsülleme (Encapsulation):** Property doğrulamaları ile IP adresi, önem puanı, e-posta formatı ve yaşam döngüsü durum geçişlerinin kontrolü.
* **Çok Biçimlilik (Polymorphism):** Her alt sınıfın kendi risk puanı (`calculate_risk_score`), öncelik puanı (`calculate_priority_score` / `calculate_priority`) ve özet metni üretmesi.
* **Veri Kalıcılığı (`repository.py`):** JSON formatında kaydetme ve geri yükleme desteği.
* **İş Kuralları ve Entegrasyon (`Service` sınıfları):** Envanterde bulunmayan varlığa zafiyet/olay açılmasının engellenmesi ve kritik olaylarda varlığın otomatik izole edilmesi.
* **Denetim ve Raporlama (`reporting.py`):** İşlem geçmişi kaydı (`AuditLog`), özel hata sınıfları ve metin/JSON yönetici raporları.


## Görev Paylaşımımız

**Ulaş Çepni (ulasceep)**

app/modules/module_1/base.py: AssetBase

app/modules/module_1/implementations.py: ServerAsset, WorkstationAsset, NetworkDeviceAsset, AssetService

app/modules/module_1/repository.py: AssetRepository

app/modules/module_1/reporting.py: AssetModuleError, AssetReportError, AssetAuditLog, AssetReportGenerator

app/modules/module_1/demo.py

tests/test_module_1.py: TestModule1AssetManagement

main.py: CyberSecurityPlatform


**Metehan Argun (meteargunn)**

app/modules/module_2/base.py: VulnerabilityBase

app/modules/module_2/implementations.py: SoftwareVulnerability, ConfigurationVulnerability, WeakPasswordVulnerability, VulnerabilityService

app/modules/module_2/repository.py: VulnerabilityRepository

app/modules/module_2/reporting.py: VulnerabilityModuleError, VulnerabilityReportError, VulnerabilityAuditLog, VulnerabilityReportGenerator

app/modules/module_2/demo.py

tests/test_module_2.py: TestModule2VulnerabilityManagement

tests/test_integration.py: TestCyberSecurityPlatformIntegration


**Tunahan Çelik (tunahancelik19)**

app/modules/module_3/base.py: IncidentBase

app/modules/module_3/implementations.py: MalwareIncident, PhishingIncident, UnauthorizedAccessIncident, IncidentService

app/modules/module_3/repository.py: IncidentRepository

app/modules/module_3/reporting.py: IncidentModuleError, IncidentReportError, IncidentAuditLog, IncidentReportGenerator

app/modules/module_3/demo.py

tests/test_module_3.py: TestModule3IncidentManagement

README.md



## Klasör Yapısı

```text
HititUniNYPProject-MUT-CyberSecurity/
├── app/
│   └── modules/
│       ├── module_1/   # Varlık Yönetimi (base, implementations, repository, reporting, demo)
│       ├── module_2/   # Zafiyet Yönetimi (base, implementations, repository, reporting, demo)
│       └── module_3/   # Olay Yönetimi (base, implementations, repository, reporting, demo)
├── tests/
│   ├── test_module_1.py
│   ├── test_module_2.py
│   ├── test_module_3.py
│   └── test_integration.py
├── main.py             # Üç modülü birleştiren etkileşimli konsol uygulaması
└── README.md