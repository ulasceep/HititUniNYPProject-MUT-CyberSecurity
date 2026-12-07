from pathlib import Path
from app.modules.module_3.implementations import (
    IncidentService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from app.modules.module_3.reporting import IncidentAuditLog, IncidentReportGenerator
from app.modules.module_3.repository import IncidentRepository


# Demo senaryosu icin ornek malware, phishing ve yetkisiz erisim olaylari uretir
def create_sample_incidents() -> list:
    return [
        MalwareIncident(
            incident_id="INC-MAL-001",
            asset_id="AST-SRV-001",
            description="Veritabani sunucusunda supheli sifreleme sureci tespit edildi.",
            file_hash="a1b2c3d4e5f67890",
            malware_family="LockBit",
            is_spreading=True,
            priority="high",
            opened_at="2026-12-07T09:00:00",
        ),
        MalwareIncident(
            incident_id="INC-MAL-002",
            asset_id="AST-WKS-002",
            description="Test bilgisayarinda reklam yazilimi karantinaya alindi.",
            file_hash="9876543210abcdef",
            malware_family="AdwareGen",
            is_spreading=False,
            priority="medium",
            opened_at="2026-12-07T10:30:00",
        ),
        PhishingIncident(
            incident_id="INC-PHS-001",
            asset_id="AST-WKS-001",
            description="Finans ekibine sahte fatura baglantisi gonderildi.",
            sender_address="fatura@sahte-domain.com",
            clicked_link=True,
            credentials_compromised=True,
            priority="medium",
            opened_at="2026-12-07T11:15:00",
        ),
        UnauthorizedAccessIncident(
            incident_id="INC-UAC-001",
            asset_id="AST-SRV-002",
            description="Dis web portalinda SSH uzerinden kaba kuvvet denemesi yapildi.",
            source_ip="185.220.101.45",
            failed_attempts=75,
            privilege_escalated=False,
            priority="high",
            opened_at="2026-12-07T13:00:00",
        ),
    ]


# Modul 3 olay yonetimi bagimsiz demo akisini calistirir
def run_demo() -> None:
    print("=== MODUL 3: GUVENLIK OLAYI YONETIMI DEMO ===\n")
    repository = IncidentRepository()
    service = IncidentService(repository)
    audit_log = IncidentAuditLog()
    reporter = IncidentReportGenerator(repository)

    print("1. Ornek guvenlik olaylari kaydediliyor...")
    for incident in create_sample_incidents():
        incident.calculate_priority("high")
        service.report_incident(incident)
        audit_log.record(incident.incident_id, "REPORT", responder="tunahan", details=incident.description)
    print(f"Toplam kayitli olay sayisi: {repository.count()}\n")

    print("2. Polimorfik olay ozetleri:")
    for summary in service.generate_incident_summaries():
        print(f"   - {summary}")

    print("\n3. Oncelik sirasina gore acik olaylar:")
    for inc in service.get_prioritized_open_incidents():
        print(f"   - {inc.incident_id} | Oncelik: {inc.priority} | Durum: {inc.status}")

    print("\n4. Olay yasam dongusu (Inceleme -> Kontrol Altina Alma -> Kapatma):")
    service.start_investigation("INC-MAL-002")
    audit_log.record("INC-MAL-002", "INVESTIGATE", responder="soc_1", details="Dosya analizi baslatildi")
    service.contain_incident("INC-MAL-002")
    audit_log.record("INC-MAL-002", "CONTAIN", responder="soc_1", details="Cihaz agdan izole edildi")
    service.close_incident("INC-MAL-002", closed_at="2026-12-07T14:30:00")
    audit_log.record("INC-MAL-002", "CLOSE", responder="soc_1", details="Temizleme tamamlandi")
    print(f"   - Ortalama cozulme suresi: {service.calculate_average_resolution_hours()} saat")

    print("\n5. Hata yonetimi kontrolu (Gecersiz IP testi):")
    try:
        invalid_inc = UnauthorizedAccessIncident("INC-ERR-001", "AST-SRV-001", "Hatali IP", "999.1.1.1")
        service.report_incident(invalid_inc)
    except ValueError as err:
        print(f"   - Beklenen hata yakalandi: {err}")

    print("\n6. JSON kayit ve yeniden yukleme testi:")
    temp_json = Path("data/module_3_demo_incidents.json")
    repository.save_to_json(str(temp_json))
    reloaded_repo = IncidentRepository()
    loaded_count = reloaded_repo.load_from_json(str(temp_json))
    print(f"   - JSON dosyasindan geri yuklenen olay sayisi: {loaded_count}")
    if temp_json.exists():
        temp_json.unlink()

    print("\n7. Yonetici Olay Raporu:")
    print(reporter.format_text_report())

    print("\n8. Acil Acik Olaylar ve Denetim Kaydi:")
    print(f"   - Acil Mudahale Gerektiren Olay Sayisi: {len(reporter.get_urgent_open_incidents())}")
    print(f"   - Toplam Denetim Kaydi: {audit_log.count()}")
    print("\n=== MODUL 3 DEMO BASARIYLA TAMAMLANDI ===")


if __name__ == "__main__":
    run_demo()