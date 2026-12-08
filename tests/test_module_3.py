import tempfile
import unittest
from pathlib import Path
from app.modules.module_1.implementations import ServerAsset
from app.modules.module_1.repository import AssetRepository
from app.modules.module_3.implementations import (
    IncidentService,
    MalwareIncident,
    PhishingIncident,
    UnauthorizedAccessIncident,
)
from app.modules.module_3.reporting import (
    IncidentAuditLog,
    IncidentReportError,
    IncidentReportGenerator,
)
from app.modules.module_3.repository import IncidentRepository


# Modul 3 olay siniflari, repository, servis ve raporlama testleri
class TestModule3IncidentManagement(unittest.TestCase):
    # Her testten once temiz repository, servis ve ornek olaylar hazirlar
    def setUp(self):
        self.repo = IncidentRepository()
        self.service = IncidentService(self.repo)
        self.audit = IncidentAuditLog()
        self.reporter = IncidentReportGenerator(self.repo)

        self.malware = MalwareIncident(
            incident_id="INC-MAL-101",
            asset_id="AST-SRV-001",
            description="Sunucuda yayilan zararli yazilim tespit edildi.",
            file_hash="a1b2c3d4e5f67890",
            malware_family="LockBit",
            is_spreading=True,
            priority="high",
            opened_at="2026-12-08T09:00:00",
        )
        self.phishing = PhishingIncident(
            incident_id="INC-PHS-101",
            asset_id="AST-WKS-001",
            description="Sahte fatura oltalama baglantisi tiklandi.",
            sender_address="fatura@sahte-domain.com",
            clicked_link=True,
            credentials_compromised=False,
            priority="medium",
            opened_at="2026-12-08T10:00:00",
        )
        self.unauth = UnauthorizedAccessIncident(
            incident_id="INC-UAC-101",
            asset_id="AST-SRV-002",
            description="SSH uzerinden coklu basarisiz giris denemesi.",
            source_ip="185.220.101.45",
            failed_attempts=80,
            privilege_escalated=False,
            priority="high",
            opened_at="2026-12-08T11:00:00",
        )

    # Olay ekleme, ID ile sorgulama ve varlik bazli filtrelemeyi dogrular
    def test_report_and_query_incidents(self):
        self.service.report_incident(self.malware)
        self.service.report_incident(self.phishing)
        self.assertEqual(self.repo.count(), 2)
        self.assertTrue(self.repo.exists("INC-MAL-101"))
        self.assertEqual(len(self.service.list_by_asset("AST-SRV-001")), 1)

    # Ayni ID ile mukerrer olay eklenmesinin engellendigini test eder
    def test_duplicate_incident_id_rejected(self):
        self.service.report_incident(self.malware)
        with self.assertRaises(ValueError):
            self.service.report_incident(self.malware)

    # Varlik deposu bagliyken olmayan varliga olay acilamadigini ve onceligin hesaplandigini dogrular
    def test_asset_repository_integration_check(self):
        asset_repo = AssetRepository()
        asset_repo.add(ServerAsset("AST-SRV-001", "DB", "10.0.1.10", "IT", "Linux", criticality="high"))
        integrated_service = IncidentService(self.repo, asset_repo)

        integrated_service.report_incident(self.malware)
        self.assertEqual(self.repo.count(), 1)
        self.assertEqual(self.malware.priority, "critical")
        with self.assertRaises(KeyError):
            integrated_service.report_incident(self.phishing)

    # Gecersiz IP veya gecersiz e-posta durumunda ValueError firlatildigini dogrular
    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            UnauthorizedAccessIncident("INC-ERR-1", "AST-1", "Hatali IP", "999.1.1.1")
        with self.assertRaises(ValueError):
            PhishingIncident("INC-ERR-2", "AST-1", "Hatali Mail", "gecersiz-mail")

    # Olay guncelleme ve yasakli alan korumasini test eder
    def test_update_incident_and_forbidden_fields(self):
        self.service.report_incident(self.phishing)
        updated = self.service.update_incident("INC-PHS-101", credentials_compromised=True)
        self.assertTrue(updated.credentials_compromised)
        with self.assertRaises(ValueError):
            self.service.update_incident("INC-PHS-101", asset_id="AST-YENI")

    # Olay yasam dongusu (investigating -> contained -> closed) ve cozulme suresini dogrular
    def test_lifecycle_and_resolution_hours(self):
        self.service.report_incident(self.phishing)
        self.service.start_investigation("INC-PHS-101")
        self.assertEqual(self.phishing.status, "investigating")

        self.service.contain_incident("INC-PHS-101")
        self.assertEqual(self.phishing.status, "contained")

        self.service.close_incident("INC-PHS-101", closed_at="2026-12-08T13:00:00")
        self.assertEqual(self.phishing.status, "closed")
        self.assertEqual(self.service.calculate_average_resolution_hours(), 3.0)

    # Polimorfik oncelik siralamasi ve ozet uretimini test eder
    def test_polymorphic_priority_and_summaries(self):
        self.malware.calculate_priority("high")
        self.service.report_incident(self.malware)
        self.service.report_incident(self.phishing)
        self.service.report_incident(self.unauth)

        ordered = self.service.get_prioritized_open_incidents()
        self.assertEqual(len(ordered), 3)
        self.assertEqual(ordered[0].priority, "critical")

        summaries = self.service.generate_incident_summaries()
        self.assertEqual(len(summaries), 3)
        self.assertTrue(any("LockBit" in text for text in summaries))

    # Varlik bazli olay raporu ve oncelik filtrelemesini dogrular
    def test_asset_incident_report_and_filter(self):
        self.malware.calculate_priority("high")
        self.service.report_incident(self.malware)
        self.service.report_incident(self.phishing)

        criticals = self.service.list_by_priority("critical")
        self.assertEqual(len(criticals), 1)

        report = self.service.get_asset_incident_report("AST-SRV-001")
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["critical_count"], 1)

    # Olay silme ve olmayan ID icin KeyError kontrolunu test eder
    def test_remove_incident(self):
        self.service.report_incident(self.unauth)
        removed = self.service.remove_incident("INC-UAC-101")
        self.assertEqual(removed.incident_id, "INC-UAC-101")
        self.assertEqual(self.repo.count(), 0)
        with self.assertRaises(KeyError):
            self.service.remove_incident("INC-YOK-999")

    # JSON kaydetme ve yeni bir repository nesnesine geri yukleme akisini test eder
    def test_json_save_and_load(self):
        self.service.report_incident(self.malware)
        self.service.report_incident(self.phishing)
        self.service.report_incident(self.unauth)

        with tempfile.TemporaryDirectory() as tmp_dir:
            file_path = Path(tmp_dir) / "incidents_test.json"
            self.repo.save_to_json(str(file_path))

            new_repo = IncidentRepository()
            loaded = new_repo.load_from_json(str(file_path))
            self.assertEqual(loaded, 3)
            self.assertIsInstance(new_repo.get_by_id("INC-MAL-101"), MalwareIncident)
            self.assertIsInstance(new_repo.get_by_id("INC-PHS-101"), PhishingIncident)
            self.assertIsInstance(new_repo.get_by_id("INC-UAC-101"), UnauthorizedAccessIncident)

    # Denetim kaydi ve raporlama sinifinin bos/dolu durumlarini test eder
    def test_audit_log_and_report_generator(self):
        self.audit.record("INC-MAL-101", "report", responder="tunahan", details="Ilk kayit")
        self.assertEqual(self.audit.count(), 1)
        self.assertEqual(len(self.audit.get_entries_by_incident("INC-MAL-101")), 1)

        with self.assertRaises(IncidentReportError):
            self.reporter.build_executive_summary()

        self.service.report_incident(self.malware)
        self.service.report_incident(self.phishing)
        summary = self.reporter.build_executive_summary()
        self.assertEqual(summary["total_incidents"], 2)
        self.assertIn("SIBER GUVENLIK OLAY YONETIMI RAPORU", self.reporter.format_text_report())

        with tempfile.TemporaryDirectory() as tmp_dir:
            out_path = Path(tmp_dir) / "incident_report.json"
            exported = self.reporter.export_report_to_json(str(out_path))
            self.assertTrue(Path(exported).exists())


if __name__ == "__main__":
    unittest.main()