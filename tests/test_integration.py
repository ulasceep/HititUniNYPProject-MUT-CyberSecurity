import unittest
from app.modules.module_2.implementations import SoftwareVulnerability
from app.modules.module_3.implementations import MalwareIncident
from main import CyberSecurityPlatform


# Uc modulun main.py uzerinden birlikte calismasini dogrulayan entegrasyon testleri
class TestCyberSecurityPlatformIntegration(unittest.TestCase):
    # Her testten once ornek verilerle yuklenmis temiz bir platform olusturur
    def setUp(self):
        self.platform = CyberSecurityPlatform()
        self.platform.seed_sample_data()

    # Ornek veri yuklemesinin uc depoya da eksiksiz yapildigini dogrular
    def test_seed_sample_data_populates_all_repositories(self):
        self.assertEqual(self.platform.asset_repo.count(), 4)
        self.assertEqual(self.platform.vuln_repo.count(), 3)
        self.assertEqual(self.platform.incident_repo.count(), 3)
        self.assertEqual(self.platform.asset_audit.count(), 4)

    # Envanterde olmayan bir varliga zafiyet veya olay acilamadigini test eder
    def test_cross_module_asset_existence_guard(self):
        invalid_vuln = SoftwareVulnerability(
            vuln_id="VUL-INT-999",
            asset_id="AST-YOK-999",
            title="Gecersiz Varlik Zafiyeti",
            severity_score=7.0,
            due_date="2026-12-30",
            software_version="1.0",
        )
        invalid_incident = MalwareIncident(
            incident_id="INC-INT-999",
            asset_id="AST-YOK-999",
            description="Gecersiz varlik olayi",
            file_hash="abcdef1234567890",
            malware_family="TestMalware",
            is_spreading=True,
        )
        with self.assertRaises(KeyError):
            self.platform.vuln_service.report_vulnerability(invalid_vuln)
        with self.assertRaises(KeyError):
            self.platform.incident_service.report_incident(invalid_incident)

    # Entegre senaryoda kritik olayli varligin otomatik izole edildigini ve durum guncellemelerini test eder
    def test_integrated_scenario_auto_isolation_and_updates(self):
        self.platform.run_integrated_scenario()

        isolated_assets = self.platform.asset_service.list_isolated_assets()
        isolated_ids = [asset.asset_id for asset in isolated_assets]
        self.assertIn("AST-SRV-002", isolated_ids)

        fixed_vuln = self.platform.vuln_repo.get_by_id("VUL-SW-001")
        self.assertEqual(fixed_vuln.status, "fixed")

        closed_incident = self.platform.incident_repo.get_by_id("INC-PHS-001")
        self.assertEqual(closed_incident.status, "closed")

        auto_isolate_logs = self.platform.asset_audit.get_entries_by_action("AUTO_ISOLATE")
        self.assertGreaterEqual(len(auto_isolate_logs), 1)

    # Uc modulun raporlayicilarinin hatasiz metin raporu urettigini dogrular
    def test_all_module_reporters_generate_output(self):
        asset_report = self.platform.asset_reporter.format_text_report()
        vuln_report = self.platform.vuln_reporter.format_text_report()
        incident_report = self.platform.incident_reporter.format_text_report()

        self.assertIn("VARLIK ENVANTERI RISK RAPORU", asset_report)
        self.assertIn("ZAFIYET YONETIMI RISK RAPORU", vuln_report)
        self.assertIn("SIBER GUVENLIK OLAY YONETIMI RAPORU", incident_report)


if __name__ == "__main__":
    unittest.main()