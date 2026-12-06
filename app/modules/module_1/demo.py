from pathlib import Path
from app.modules.module_1.implementations import (
    AssetService,
    NetworkDeviceAsset,
    ServerAsset,
    WorkstationAsset,
)
from app.modules.module_1.reporting import AssetAuditLog, AssetReportGenerator
from app.modules.module_1.repository import AssetRepository


# Demo senaryosu icin ornek sunucu, is istasyonu ve ag cihazi nesneleri uretir
def create_sample_assets() -> list:
    return [
        ServerAsset(
            asset_id="AST-SRV-001",
            name="Ana Veritabani Sunucusu",
            ip_address="10.0.1.10",
            owner_unit="Bilgi Islem",
            operating_system="Ubuntu Server 22.04 LTS",
            is_public_facing=False,
            open_services_count=3,
            criticality="high",
        ),
        ServerAsset(
            asset_id="AST-SRV-002",
            name="Dis Web Portali",
            ip_address="10.0.1.25",
            owner_unit="Bilgi Islem",
            operating_system="Debian 12",
            is_public_facing=True,
            open_services_count=6,
            criticality="high",
        ),
        WorkstationAsset(
            asset_id="AST-WKS-001",
            name="Finans Muduru Bilgisayari",
            ip_address="10.0.2.40",
            owner_unit="Finans",
            assigned_user="Ahmet Yilmaz",
            antivirus_active=True,
            disk_encrypted=True,
            criticality="medium",
        ),
        WorkstationAsset(
            asset_id="AST-WKS-002",
            name="Stajyer Test Bilgisayari",
            ip_address="10.0.2.88",
            owner_unit="Ar-Ge",
            assigned_user="Elif Kaya",
            antivirus_active=False,
            disk_encrypted=False,
            criticality="medium",
        ),
        NetworkDeviceAsset(
            asset_id="AST-NET-001",
            name="Merkez Omurga Switch",
            ip_address="10.0.0.1",
            owner_unit="Ag Guvenligi",
            port_count=48,
            firmware_version="4.2.1",
            is_managed=True,
            criticality="high",
        ),
    ]


# Modul 1 varlik yonetimi bagimsiz demo akisini calistirir
def run_demo() -> None:
    print("=== MODUL 1: VARLIK YONETIM MODULU DEMO ===\n")
    repository = AssetRepository()
    service = AssetService(repository)
    audit_log = AssetAuditLog()
    reporter = AssetReportGenerator(repository)

    print("1. Ornek varliklar envantere ekleniyor...")
    for asset in create_sample_assets():
        service.add_asset(asset)
        audit_log.record(asset.asset_id, "ADD", actor="ulas", details=f"{asset.name} eklendi")
    print(f"Toplam kayitli varlik sayisi: {repository.count()}\n")

    print("2. Polimorfik varlik ozetleri:")
    for summary in service.generate_inventory_summaries():
        print(f"   - {summary}")

    print("\n3. Risk analizi ve yuksek riskli varliklar:")
    print(f"   - Envanter ortalama risk puani: {service.calculate_average_risk()} / 100")
    for risky in service.get_highest_risk_assets(threshold=70.0):
        print(f"   - Yuksek Risk: {risky.asset_id} ({risky.name}) -> {risky.calculate_risk_score()}")

    print("\n4. Varlik guncelleme ve izolasyon senaryosu:")
    service.update_asset("AST-WKS-002", antivirus_active=True)
    audit_log.record("AST-WKS-002", "UPDATE", actor="ulas", details="Antivirus aktif edildi")
    service.isolate_asset("AST-SRV-002")
    audit_log.record("AST-SRV-002", "ISOLATE", actor="soc_team", details="Supheli trafik nedeniyle izole edildi")
    print(f"   - Izole edilen varlik sayisi: {len(service.list_isolated_assets())}")
    service.restore_asset("AST-SRV-002")
    audit_log.record("AST-SRV-002", "RESTORE", actor="soc_team", details="Kontrol sonrasi tekrar aktif edildi")
    print(f"   - Geri alma sonrasi izole sayisi: {len(service.list_isolated_assets())}")

    print("\n5. Hata yonetimi kontrolu (Gecersiz IP testi):")
    try:
        invalid_server = ServerAsset("AST-ERR-001", "Hatali Sunucu", "999.10.10.1", "Test", "Linux")
        service.add_asset(invalid_server)
    except ValueError as err:
        print(f"   - Beklenen hata yakalandi: {err}")

    print("\n6. JSON kayit ve yeniden yukleme testi:")
    temp_json = Path("data/module_1_demo_assets.json")
    repository.save_to_json(str(temp_json))
    reloaded_repo = AssetRepository()
    loaded_count = reloaded_repo.load_from_json(str(temp_json))
    print(f"   - JSON dosyasindan geri yuklenen varlik sayisi: {loaded_count}")
    if temp_json.exists():
        temp_json.unlink()

    print("\n7. Yonetici Risk Raporu:")
    print(reporter.format_text_report())

    print("\n8. Birim Bazli Karsilastirma ve Denetim Kaydi:")
    print(f"   - Birim Raporu: {reporter.build_unit_comparison()}")
    print(f"   - Toplam Denetim Kaydi: {audit_log.count()}")
    print("\n=== MODUL 1 DEMO BASARIYLA TAMAMLANDI ===")


if __name__ == "__main__":
    run_demo()