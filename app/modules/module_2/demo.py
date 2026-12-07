from pathlib import Path
from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    VulnerabilityService,
    WeakPasswordVulnerability,
)
from app.modules.module_2.reporting import (
    VulnerabilityAuditLog,
    VulnerabilityReportGenerator,
)
from app.modules.module_2.repository import VulnerabilityRepository


# Demo senaryosu icin ornek yazilim, yapilandirma ve zayif parola zafiyetleri uretir
def create_sample_vulnerabilities() -> list:
    return [
        SoftwareVulnerability(
            vuln_id="VUL-SW-001",
            asset_id="AST-SRV-001",
            title="OpenSSL Uzaktan Kod Calistirma Acigi",
            severity_score=9.4,
            due_date="2026-12-01",
            software_version="3.0.2",
            software_name="OpenSSL",
            patch_available=False,
        ),
        SoftwareVulnerability(
            vuln_id="VUL-SW-002",
            asset_id="AST-SRV-002",
            title="Nginx HTTP/2 Hizmet Aksatma Acigi",
            severity_score=7.5,
            due_date="2026-12-20",
            software_version="1.18.0",
            software_name="Nginx",
            patch_available=True,
        ),
        ConfigurationVulnerability(
            vuln_id="VUL-CFG-001",
            asset_id="AST-NET-001",
            title="Varsayilan SNMP Topluluk Dizisi Acik",
            severity_score=8.1,
            due_date="2026-12-05",
            misconfigured_setting="snmp-community=public",
            config_file="switch.cfg",
            exposes_network=True,
        ),
        WeakPasswordVulnerability(
            vuln_id="VUL-PWD-001",
            asset_id="AST-WKS-001",
            title="Yonetici Hesabinda Zayif Parola ve MFA Eksikligi",
            severity_score=8.8,
            due_date="2026-12-15",
            account_name="admin_finans",
            is_privileged=True,
            mfa_enabled=False,
        ),
    ]


# Modul 2 zafiyet yonetimi bagimsiz demo akisini calistirir
def run_demo() -> None:
    print("=== MODUL 2: ZAFIYET YONETIMI MODULU DEMO ===\n")
    repository = VulnerabilityRepository()
    service = VulnerabilityService(repository)
    audit_log = VulnerabilityAuditLog()
    reporter = VulnerabilityReportGenerator(repository)

    print("1. Ornek zafiyet kayitlari sisteme ekleniyor...")
    for vuln in create_sample_vulnerabilities():
        service.report_vulnerability(vuln)
        audit_log.record(vuln.vuln_id, "REPORT", analyst="metehan", details=vuln.title)
    print(f"Toplam kayitli zafiyet sayisi: {repository.count()}\n")

    print("2. Polimorfik zafiyet ozetleri:")
    for summary in service.generate_vulnerability_summaries():
        print(f"   - {summary}")

    print("\n3. Oncelik kuyrugu ve ortalama oncelik puani:")
    print(f"   - Ortalama oncelik puani: {service.calculate_average_priority()} / 100")
    for item in service.get_prioritized_queue():
        print(f"   - {item.vuln_id} | Oncelik: {item.calculate_priority_score()} | Gecikmis: {item.is_overdue()}")

    print("\n4. Zafiyet giderme yasam dongusu (In_Fix -> Fixed ve Risk Kabul):")
    service.start_remediation("VUL-SW-002")
    audit_log.record("VUL-SW-002", "IN_FIX", analyst="sec_ops", details="Yama test ortaminda uygulandi")
    service.mark_as_fixed("VUL-SW-002")
    audit_log.record("VUL-SW-002", "FIXED", analyst="sec_ops", details="Canli sunucuda guncelleme tamamlandi")
    service.accept_risk("VUL-PWD-001")
    audit_log.record("VUL-PWD-001", "ACCEPT", analyst="ciso", details="Gecici risk kabul onayi verildi")
    print(f"   - Gecikmis acik zafiyet sayisi: {len(service.list_overdue_vulnerabilities())}")

    print("\n5. Hata yonetimi kontrolu (Gecersiz onem puani testi):")
    try:
        invalid_vuln = SoftwareVulnerability("VUL-ERR-001", "AST-SRV-001", "Hatali Puan", 15.0, "2026-12-30", "1.0")
        service.report_vulnerability(invalid_vuln)
    except ValueError as err:
        print(f"   - Beklenen hata yakalandi: {err}")

    print("\n6. JSON kayit ve yeniden yukleme testi:")
    temp_json = Path("data/module_2_demo_vulns.json")
    repository.save_to_json(str(temp_json))
    reloaded_repo = VulnerabilityRepository()
    loaded_count = reloaded_repo.load_from_json(str(temp_json))
    print(f"   - JSON dosyasindan geri yuklenen zafiyet sayisi: {loaded_count}")
    if temp_json.exists():
        temp_json.unlink()

    print("\n7. Yonetici Zafiyet Raporu:")
    print(reporter.format_text_report())

    print("\n8. Acil Zafiyetler ve Denetim Kaydi:")
    print(f"   - Acil Giderilmesi Gereken Zafiyet Sayisi: {len(reporter.get_urgent_vulnerabilities())}")
    print(f"   - Toplam Denetim Kaydi: {audit_log.count()}")
    print("\n=== MODUL 2 DEMO BASARIYLA TAMAMLANDI ===")


if __name__ == "__main__":
    run_demo()