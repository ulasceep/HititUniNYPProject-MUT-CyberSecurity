import tempfile
import unittest
from pathlib import Path
from app.modules.module_1.implementations import (
    AssetService,
    NetworkDeviceAsset,
    ServerAsset,
    WorkstationAsset,
)
from app.modules.module_1.reporting import (
    AssetAuditLog,
    AssetReportError,
    AssetReportGenerator,
)
from app.modules.module_1.repository import AssetRepository


# Modul 1 varlik siniflari, repository, servis ve raporlama testleri
class TestModule1AssetManagement(unittest.TestCase):
    # Her testten once temiz repository, servis ve ornek varliklar hazirlar
    def setUp(self):
        self.repo = AssetRepository()
        self.service = AssetService(self.repo)
        self.audit = AssetAuditLog()
        self.reporter = AssetReportGenerator(self.repo)

        self.server = ServerAsset(
            asset_id="AST-SRV-101",
            name="Veritabani Sunucusu",
            ip_address="192.168.1.10",
            owner_unit="Bilgi Islem",
            operating_system="Ubuntu 22.04",
            is_public_facing=True,
            open_services_count=5,
            criticality="high",
        )
        self.workstation = WorkstationAsset(
            asset_id="AST-WKS-101",
            name="Muhasebe PC",
            ip_address="192.168.1.20",
            owner_unit="Finans",
            assigned_user="Ayse Demir",
            antivirus_active=False,
            disk_encrypted=False,
            criticality="medium",
        )
        self.network_dev = NetworkDeviceAsset(
            asset_id="AST-NET-101",
            name="Ana Switch",
            ip_address="192.168.1.1",
            owner_unit="Ag Guvenligi",
            port_count=24,
            firmware_version="3.1.0",
            is_managed=True,
            criticality="high",
        )

    # Varlik ekleme, ID/IP ile sorgulama ve sayim islemlerini dogrular
    def test_add_and_query_assets(self):
        self.service.add_asset(self.server)
        self.service.add_asset(self.workstation)
        self.assertEqual(self.repo.count(), 2)
        self.assertTrue(self.repo.exists("AST-SRV-101"))
        self.assertEqual(self.repo.get_by_ip("192.168.1.20").asset_id, "AST-WKS-101")

    # Ayni ID veya ayni IP ile mukerrer kayit eklenmesinin engellendigini test eder
    def test_duplicate_id_and_ip_rejected(self):
        self.service.add_asset(self.server)
        same_ip_asset = WorkstationAsset(
            asset_id="AST-WKS-999",
            name="Cakisan PC",
            ip_address="192.168.1.10",
            owner_unit="Test",
            assigned_user="Ali",
        )
        with self.assertRaises(ValueError):
            self.service.add_asset(self.server)
        with self.assertRaises(ValueError):
            self.service.add_asset(same_ip_asset)

    # Gecersiz IP veya gecersiz kritiklik degerlerinde ValueError firlatildigini dogrular
    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            ServerAsset("AST-ERR-1", "Hatali", "999.0.0.1", "IT", "Linux")
        with self.assertRaises(ValueError):
            self.server.criticality = "super_high"

    # Varlik guncelleme ve yasakli alan korumasini test eder
    def test_update_asset_and_forbidden_fields(self):
        self.service.add_asset(self.workstation)
        updated = self.service.update_asset("AST-WKS-101", antivirus_active=True, owner_unit="Denetim")
        self.assertTrue(updated.antivirus_active)
        self.assertEqual(updated.owner_unit, "Denetim")
        with self.assertRaises(ValueError):
            self.service.update_asset("AST-WKS-101", created_at="2020-01-01")

    # Izolasyon, geri alma ve emekli etme durum gecislerini dogrular
    def test_lifecycle_isolate_restore_retire(self):
        self.service.add_asset(self.server)
        self.service.isolate_asset("AST-SRV-101")
        self.assertEqual(self.server.status, "isolated")
        self.assertEqual(len(self.service.list_isolated_assets()), 1)

        self.service.restore_asset("AST-SRV-101")
        self.assertEqual(self.server.status, "active")

        self.service.retire_asset("AST-SRV-101")
        self.assertEqual(self.server.status, "retired")

    # Polimorfik risk hesaplama ve ozet uretimi metotlarini test eder
    def test_polymorphic_risk_and_summaries(self):
        self.service.add_asset(self.server)
        self.service.add_asset(self.workstation)
        self.service.add_asset(self.network_dev)

        avg_risk = self.service.calculate_average_risk()
        self.assertGreater(avg_risk, 0.0)
        self.assertLessEqual(avg_risk, 100.0)

        summaries = self.service.generate_inventory_summaries()
        self.assertEqual(len(summaries), 3)
        self.assertTrue(any("[Sunucu]" in text for text in summaries))
        self.assertTrue(any("[Is Istasyonu]" in text for text in summaries))
        self.assertTrue(any("[Ag Cihazi]" in text for text in summaries))

    # Filtreleme ve birim bazli risk raporu sonuclarini dogrular
    def test_filtering_and_unit_report(self):
        self.service.add_asset(self.server)
        self.service.add_asset(self.workstation)
        self.service.add_asset(self.network_dev)

        criticals = self.service.list_critical_assets()
        self.assertEqual(len(criticals), 2)

        unit_report = self.service.get_unit_risk_report("Bilgi Islem")
        self.assertEqual(unit_report["total_assets"], 1)
        self.assertEqual(unit_report["isolated_count"], 0)

    # Envanterden varlik silme ve olmayan ID icin KeyError kontrolunu test eder
    def test_remove_asset(self):
        self.service.add_asset(self.server)
        removed = self.service.remove_asset("AST-SRV-101")
        self.assertEqual(removed.asset_id, "AST-SRV-101")
        self.assertEqual(self.repo.count(), 0)
        with self.assertRaises(KeyError):
            self.service.remove_asset("AST-YOK-999")

    # JSON kaydetme ve yeni bir repository nesnesine geri yukleme akisini test eder
    def test_json_save_and_load(self):
        self.service.add_asset(self.server)
        self.service.add_asset(self.workstation)
        self.service.add_asset(self.network_dev)

        with tempfile.TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "assets_test.json"
            self.repo.save_to_json(str(file_path))

            new_repo = AssetRepository()
            loaded = new_repo.load_from_json(str(file_path))
            self.assertEqual(loaded, 3)
            self.assertIsInstance(new_repo.get_by_id("AST-SRV-101"), ServerAsset)
            self.assertIsInstance(new_repo.get_by_id("AST-WKS-101"), WorkstationAsset)
            self.assertIsInstance(new_repo.get_by_id("AST-NET-101"), NetworkDeviceAsset)

    # Denetim kaydi (AssetAuditLog) ekleme ve filtreleme islemlerini dogrular
    def test_audit_log_operations(self):
        self.audit.record("AST-SRV-101", "add", actor="ulas", details="Ilk kayit")
        self.audit.record("AST-SRV-101", "isolate", actor="soc", details="Izole edildi")
        self.assertEqual(self.audit.count(), 2)
        self.assertEqual(len(self.audit.get_entries_by_asset("AST-SRV-101")), 2)
        self.assertEqual(len(self.audit.get_entries_by_action("ISOLATE")), 1)

    # Raporlama sinifinin bos envanter hatasini ve dolu rapor ciktisini test eder
    def test_report_generator(self):
        with self.assertRaises(AssetReportError):
            self.reporter.build_executive_summary()

        self.service.add_asset(self.server)
        self.service.add_asset(self.workstation)
        summary = self.reporter.build_executive_summary()
        self.assertEqual(summary["total_assets"], 2)
        self.assertIn("VARLIK ENVANTERI RISK RAPORU", self.reporter.format_text_report())

        with tempfile.TemporaryDirectory() as tmp_dir:
            out_path = Path(tmp_dir) / "report.json"
            exported = self.reporter.export_report_to_json(str(out_path))
            self.assertTrue(Path(exported).exists())


if __name__ == "__main__":
    unittest.main()