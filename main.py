from app.modules.module_1.implementations import (
    AssetService,
    NetworkDeviceAsset,
    ServerAsset,
    WorkstationAsset,
)
from app.modules.module_1.reporting import AssetAuditLog, AssetReportGenerator
from app.modules.module_1.repository import AssetRepository

from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    VulnerabilityService,
    WeakPasswordVulnerability,
)
from app.modules.module_2.reporting import VulnerabilityReportGenerator
from app.modules.module_2.repository import VulnerabilityRepository

from app.modules.module_3.implementations import (
    IncidentService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from app.modules.module_3.reporting import IncidentReportGenerator
from app.modules.module_3.repository import IncidentRepository


# Uc modulu tek merkezden yoneten entegre siber guvenlik platformu
class CyberSecurityPlatform:
    # Tum repository, servis ve raporlayici katmanlarini birbirine baglar
    def __init__(self):
        self.asset_repo = AssetRepository()
        self.vuln_repo = VulnerabilityRepository()
        self.incident_repo = IncidentRepository()

        self.asset_service = AssetService(self.asset_repo)
        self.vuln_service = VulnerabilityService(self.vuln_repo, self.asset_repo)
        self.incident_service = IncidentService(self.incident_repo, self.asset_repo)

        self.asset_audit = AssetAuditLog()
        self.asset_reporter = AssetReportGenerator(self.asset_repo)
        self.vuln_reporter = VulnerabilityReportGenerator(self.vuln_repo)
        self.incident_reporter = IncidentReportGenerator(self.incident_repo)

    # Uc modul icin birbiriyle iliskili ornek veri setini yukler
    def seed_sample_data(self) -> None:
        assets = [
            ServerAsset("AST-SRV-001", "Ana Veritabani Sunucusu", "10.0.1.10", "Bilgi Islem", "Ubuntu 22.04", False, 3, "high"),
            ServerAsset("AST-SRV-002", "Dis Web Portali", "10.0.1.25", "Bilgi Islem", "Debian 12", True, 6, "high"),
            WorkstationAsset("AST-WKS-001", "Finans Muduru PC", "10.0.2.40", "Finans", "Ahmet Yilmaz", True, True, "medium"),
            NetworkDeviceAsset("AST-NET-001", "Merkez Omurga Switch", "10.0.0.1", "Ag Guvenligi", 48, "4.2.1", True, "high"),
        ]
        for asset in assets:
            self.asset_service.add_asset(asset)
            self.asset_audit.record(asset.asset_id, "ADD", actor="system", details=f"{asset.name} envantere eklendi")

        vulns = [
            SoftwareVulnerability("VUL-SW-001", "AST-SRV-001", "OpenSSL RCE Acigi", 9.4, "2026-12-01", "3.0.2", "OpenSSL", False),
            ConfigurationVulnerability("VUL-CFG-001", "AST-NET-001", "SNMP Public Acik", 8.1, "2026-12-05", "snmp=public", "switch.cfg", True),
            WeakPasswordVulnerability("VUL-PWD-001", "AST-WKS-001", "MFA Eksik Yonetici Hesabi", 8.5, "2026-12-20", "admin_fin", True, False),
        ]
        for vuln in vulns:
            self.vuln_service.report_vulnerability(vuln)

        incidents = [
            MalwareIncident("INC-MAL-001", "AST-SRV-002", "Web sunucusunda yayilan zararli tespit edildi.", "a1b2c3d4e5f67890", "LockBit", True, "high", "2026-12-08T10:00:00"),
            PhishingIncident("INC-PHS-001", "AST-WKS-001", "Sahte fatura oltalama baglantisi tiklandi.", "fatura@sahte.com", True, False, "medium", "2026-12-08T11:30:00"),
            UnauthorizedAccessIncident("INC-UAC-001", "AST-SRV-001", "SSH uzerinden coklu basarisiz giris denemesi.", "185.220.101.45", 65, False, "high", "2026-12-08T12:15:00"),
        ]
        for incident in incidents:
            self.incident_service.report_incident(incident)

    # Moduller arasi otomatik mudahale senaryosunu calistirir
    def run_integrated_scenario(self) -> None:
        print("\n=== ENTEGRE SIBER GUVENLIK SENARYOSU ===")
        print("\n[1] Kritik olaylar kontrol ediliyor ve etkilenen varliklar izole ediliyor...")
        for incident in self.incident_service.get_prioritized_open_incidents():
            if incident.priority == "critical":
                asset = self.asset_repo.get_by_id(incident.asset_id)
                if asset and asset.status == "active":
                    self.asset_service.isolate_asset(asset.asset_id)
                    self.asset_audit.record(asset.asset_id, "AUTO_ISOLATE", actor="soc_engine", details=f"{incident.incident_id} nedeniyle izole edildi")
                    print(f"   -> {incident.incident_id} (CRITICAL) | Varlik izole edildi: {asset.asset_id} ({asset.name})")

        print("\n[2] Envanterde olmayan varliga zafiyet acma engeli test ediliyor...")
        try:
            fake_vuln = SoftwareVulnerability("VUL-ERR-99", "AST-YOK-999", "Test", 5.0, "2026-12-30", "1.0")
            self.vuln_service.report_vulnerability(fake_vuln)
        except KeyError as err:
            print(f"   -> Entegrasyon korumasi calisti: {err}")

        print("\n[3] Zafiyet giderme ve olay kapatma ornegi:")
        self.vuln_service.start_remediation("VUL-SW-001")
        self.vuln_service.mark_as_fixed("VUL-SW-001")
        self.incident_service.start_investigation("INC-PHS-001")
        self.incident_service.contain_incident("INC-PHS-001")
        self.incident_service.close_incident("INC-PHS-001", closed_at="2026-12-08T13:30:00")
        print("   -> VUL-SW-001 giderildi (fixed), INC-PHS-001 kapatildi (closed).")

    # Uc modulun ozet raporlarini ekrana yazdirir
    def print_all_reports(self) -> None:
        print("\n" + self.asset_reporter.format_text_report())
        print("\n" + self.vuln_reporter.format_text_report())
        print("\n" + self.incident_reporter.format_text_report())

    # Uc modulun polimorfik kayit listelerini ekrana yazdirir
    def print_all_summaries(self) -> None:
        print("\n--- VARLIKLAR (MODUL 1) ---")
        for line in self.asset_service.generate_inventory_summaries():
            print(f" * {line}")
        print("\n--- ZAFIYETLER (MODUL 2) ---")
        for line in self.vuln_service.generate_vulnerability_summaries():
            print(f" * {line}")
        print("\n--- OLAYLAR (MODUL 3) ---")
        for line in self.incident_service.generate_incident_summaries():
            print(f" * {line}")


# Kullanici icin etkilesimli konsol menusunu calistirir
def main() -> None:
    platform = CyberSecurityPlatform()
    platform.seed_sample_data()

    while True:
        print("\n==============================================")
        print(" SIBER GUVENLIK OLAY YONETIM SISTEMI (MUT) ")
        print("==============================================")
        print("1. Tum Varlik, Zafiyet ve Olaylari Listele")
        print("2. Entegre Otomatik Mudahale Senaryosunu Calistir")
        print("3. Yonetici Ozet Raporlarini Goruntule")
        print("4. Izole Edilen Varliklari Goruntule")
        print("0. Cikis")

        choice = input("Seciminiz: ").strip()
        if choice == "1":
            platform.print_all_summaries()
        elif choice == "2":
            platform.run_integrated_scenario()
        elif choice == "3":
            platform.print_all_reports()
        elif choice == "4":
            isolated = platform.asset_service.list_isolated_assets()
            if not isolated:
                print("\nSu anda izole edilmis varlik bulunmuyor.")
            else:
                for item in isolated:
                    print(f" - {item.get_asset_summary()}")
        elif choice == "0":
            print("Sistemden cikiliyor...")
            break
        else:
            print("Gecersiz secim, lutfen 0-4 arasinda bir deger girin.")


if __name__ == "__main__":
    main()