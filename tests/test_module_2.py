import tempfile
import unittest
from pathlib import Path
from app.modules.module_1.implementations import ServerAsset
from app.modules.module_1.repository import AssetRepository
from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    VulnerabilityService,
    WeakPasswordVulnerability,
)
from app.modules.module_2.reporting import (
    VulnerabilityAuditLog,
    VulnerabilityReportError,
    VulnerabilityReportGenerator,
)
from app.modules.module_2.repository import VulnerabilityRepository


# Modul 2 zafiyet siniflari, repository, servis ve raporlama testleri
class TestModule2VulnerabilityManagement(unittest.TestCase):
    # Her testten once temiz repository, servis ve ornek zafiyetler hazirlar
    def setUp(self):
        self.repo = VulnerabilityRepository()
        self.service = VulnerabilityService(self.repo)
        self.audit = VulnerabilityAuditLog()
        self.reporter = VulnerabilityReportGenerator(self.repo)

        self.sw_vuln = SoftwareVulnerability(
            vuln_id="VUL-SW-101",
            asset_id="AST-SRV-001",
            title="OpenSSL Uzaktan Kod Calistirma",
            severity_score=9.4,
            due_date="2020-01-01",
            software_version="3.0.2",
            software_name="OpenSSL",
            patch_available=False,
        )
        self.cfg_vuln = ConfigurationVulnerability(
            vuln_id="VUL-CFG-101",
            asset_id="AST-NET-001",
            title="SNMP Public Topluluk Acigi",
            severity_score=7.8,
            due_date="2030-12-31",
            misconfigured_setting="snmp=public",
            config_file="switch.cfg",
            exposes_network=True,
        )
        self.pwd_vuln = WeakPasswordVulnerability(
            vuln_id="VUL-PWD-101",
            asset_id="AST-WKS-001",
            title="Zayif Yonetici Parolasi",
            severity_score=8.5,
            due_date="2030-12-31",
            account_name="admin_fin",
            is_privileged=True,
            mfa_enabled=False,
        )

    # Zafiyet ekleme, ID ile sorgulama ve varlik bazli filtrelemeyi dogrular
    def test_report_and_query_vulnerabilities(self):
        self.service.report_vulnerability(self.sw_vuln)
        self.service.report_vulnerability(self.cfg_vuln)
        self.assertEqual(self.repo.count(), 2)
        self.assertTrue(self.repo.exists("VUL-SW-101"))
        self.assertEqual(len(self.service.list_by_asset("AST-SRV-001")), 1)

    # Ayni ID ile mukerrer zafiyet eklenmesinin engellendigini test eder
    def test_duplicate_vuln_id_rejected(self):
        self.service.report_vulnerability(self.sw_vuln)
        with self.assertRaises(ValueError):
            self.service.report_vulnerability(self.sw_vuln)

    # Varlik deposu bagliyken envanterde olmayan varliga zafiyet acilamadigini dogrular
    def test_asset_repository_integration_check(self):
        asset_repo = AssetRepository()
        asset_repo.add(ServerAsset("AST-SRV-001", "DB", "10.0.1.10", "IT", "Linux"))
        integrated_service = VulnerabilityService(self.repo, asset_repo)

        integrated_service.report_vulnerability(self.sw_vuln)
        self.assertEqual(self.repo.count(), 1)
        with self.assertRaises(KeyError):
            integrated_service.report_vulnerability(self.cfg_vuln)

    # Gecersiz onem puani veya bos ayar bilgisinde ValueError firlatildigini dogrular
    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            SoftwareVulnerability("VUL-ERR-1", "AST-1", "Hatali", 12.5, "2030-01-01", "1.0")
        with self.assertRaises(ValueError):
            ConfigurationVulnerability("VUL-ERR-2", "AST-1", "Hatali", 5.0, "2030-01-01", "ab")

    # Zafiyet guncelleme ve yasakli alan korumasini test eder
    def test_update_vulnerability_and_forbidden_fields(self):
        self.service.report_vulnerability(self.sw_vuln)
        updated = self.service.update_vulnerability("VUL-SW-101", patch_available=True)
        self.assertTrue(updated.patch_available)
        with self.assertRaises(ValueError):
            self.service.update_vulnerability("VUL-SW-101", asset_id="AST-YENI")

    # Giderme (in_fix -> fixed) ve risk kabul (accepted) yasam dongusunu dogrular
    def test_lifecycle_remediation_and_accept_risk(self):
        self.service.report_vulnerability(self.sw_vuln)
        self.service.start_remediation("VUL-SW-101")
        self.assertEqual(self.sw_vuln.status, "in_fix")

        self.service.mark_as_fixed("VUL-SW-101")
        self.assertEqual(self.sw_vuln.status, "fixed")
        self.assertEqual(self.sw_vuln.calculate_priority_score(), 0.0)
        with self.assertRaises(RuntimeError):
            self.service.accept_risk("VUL-SW-101")

        self.service.report_vulnerability(self.pwd_vuln)
        self.service.accept_risk("VUL-PWD-101")
        self.assertEqual(self.pwd_vuln.status, "accepted")

    # Polimorfik oncelik puani, kuyruk siralamasi ve ozet uretimini test eder
    def test_polymorphic_priority_and_summaries(self):
        self.service.report_vulnerability(self.sw_vuln)
        self.service.report_vulnerability(self.cfg_vuln)
        self.service.report_vulnerability(self.pwd_vuln)

        queue = self.service.get_prioritized_queue()
        self.assertEqual(len(queue), 3)
        self.assertGreaterEqual(queue[0].calculate_priority_score(), queue[-1].calculate_priority_score())
        self.assertGreater(self.service.calculate_average_priority(), 0.0)

        summaries = self.service.generate_vulnerability_summaries()
        self.assertTrue(any("[Yazilim Zafiyeti]" in text for text in summaries))
        self.assertTrue(any("[Yapilandirma Zafiyeti]" in text for text in summaries))
        self.assertTrue(any("[Zayif Parola]" in text for text in summaries))

    # Gecikmis zafiyet filtreleme ve varlik zafiyet raporunu dogrular
    def test_overdue_and_asset_report(self):
        self.service.report_vulnerability(self.sw_vuln)
        self.service.report_vulnerability(self.cfg_vuln)
        overdue = self.service.list_overdue_vulnerabilities()
        self.assertEqual(len(overdue), 1)
        self.assertEqual(overdue[0].vuln_id, "VUL-SW-101")

        report = self.service.get_asset_vulnerability_report("AST-SRV-001")
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["overdue_count"], 1)

    # Zafiyet silme ve olmayan ID icin KeyError kontrolunu test eder
    def test_remove_vulnerability(self):
        self.service.report_vulnerability(self.cfg_vuln)
        removed = self.service.remove_vulnerability("VUL-CFG-101")
        self.assertEqual(removed.vuln_id, "VUL-CFG-101")
        self.assertEqual(self.repo.count(), 0)
        with self.assertRaises(KeyError):
            self.service.remove_vulnerability("VUL-YOK-999")

    # JSON kaydetme ve yeni bir repository nesnesine geri yukleme akisini test eder
    def test_json_save_and_load(self):
        self.service.report_vulnerability(self.sw_vuln)
        self.service.report_vulnerability(self.cfg_vuln)
        self.service.report_vulnerability(self.pwd_vuln)

        with tempfile.TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "vulns_test.json"
            self.repo.save_to_json(str(file_path))

            new_repo = VulnerabilityRepository()
            loaded = new_repo.load_from_json(str(file_path))
            self.assertEqual(loaded, 3)
            self.assertIsInstance(new_repo.get_by_id("VUL-SW-101"), SoftwareVulnerability)
            self.assertIsInstance(new_repo.get_by_id("VUL-CFG-101"), ConfigurationVulnerability)
            self.assertIsInstance(new_repo.get_by_id("VUL-PWD-101"), WeakPasswordVulnerability)

    # Denetim kaydi ve raporlama sinifinin bos/dolu durumlarini test eder
    def test_audit_log_and_report_generator(self):
        self.audit.record("VUL-SW-101", "report", analyst="mete", details="Ilk kayit")
        self.assertEqual(self.audit.count(), 1)
        self.assertEqual(len(self.audit.get_entries_by_vuln("VUL-SW-101")), 1)

        with self.assertRaises(VulnerabilityReportError):
            self.reporter.build_executive_summary()

        self.service.report_vulnerability(self.sw_vuln)
        self.service.report_vulnerability(self.cfg_vuln)
        summary = self.reporter.build_executive_summary()
        self.assertEqual(summary["total_vulnerabilities"], 2)
        self.assertIn("ZAFIYET YONETIMI RISK RAPORU", self.reporter.format_text_report())

        with tempfile.TemporaryDirectory() as tmp_dir:
            out_path = Path(tmp_dir) / "vuln_report.json"
            exported = self.reporter.export_report_to_json(str(out_path))
            self.assertTrue(Path(exported).exists())


if __name__ == "__main__":
    unittest.main()