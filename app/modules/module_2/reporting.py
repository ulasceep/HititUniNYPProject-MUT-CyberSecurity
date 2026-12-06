import json
from datetime import datetime
from pathlib import Path
from app.modules.module_2.base import VulnerabilityBase


# Zafiyet yonetimi modulu islemlerinde kullanilan temel ozel hata sinifi
class VulnerabilityModuleError(Exception):
    pass


# Zafiyet raporlama surecinde bos depo veya gecersiz veri durumunda firlatilan hata
class VulnerabilityReportError(VulnerabilityModuleError):
    pass


# Zafiyet kayitlari uzerinde yapilan islemleri zaman damgasiyla kaydeden denetim sinifi
class VulnerabilityAuditLog:
    # Denetim kayit listesini bos olarak baslatir
    def __init__(self):
        self._entries: list[dict] = []

    # Belirli bir zafiyet icin yeni bir islem kaydi ekler
    def record(self, vuln_id: str, action: str, analyst: str = "sec_analyst", details: str = "") -> dict:
        if not isinstance(vuln_id, str) or len(vuln_id.strip()) < 3:
            raise ValueError("Gecersiz zafiyet ID bilgisi.")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("Islem turu bos birakilamaz.")
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "vuln_id": vuln_id.strip(),
            "action": action.strip().upper(),
            "analyst": analyst.strip() if isinstance(analyst, str) and analyst.strip() else "sec_analyst",
            "details": details.strip() if isinstance(details, str) else "",
        }
        self._entries.append(entry)
        return entry

    # Tum denetim kayitlarinin kopyasini dondurur
    def get_all_entries(self) -> list[dict]:
        return list(self._entries)

    # Belirli bir zafiyete ait tum denetim kayitlarini filtreler
    def get_entries_by_vuln(self, vuln_id: str) -> list[dict]:
        target = str(vuln_id).strip()
        return [item for item in self._entries if item["vuln_id"] == target]

    # Belirli bir islem turune gore denetim kayitlarini filtreler
    def get_entries_by_action(self, action: str) -> list[dict]:
        target = str(action).strip().upper()
        return [item for item in self._entries if item["action"] == target]

    # Toplam denetim kaydi sayisini dondurur
    def count(self) -> int:
        return len(self._entries)

    # Tum denetim kayitlarini temizler
    def clear(self) -> None:
        self._entries.clear()


# Zafiyet kayitlarindan onem dagilimi, gecikme ve yonetici raporlari ureten sinif
class VulnerabilityReportGenerator:
    SEVERITY_BANDS = (
        ("low", 0.0, 3.99),
        ("medium", 4.0, 6.99),
        ("high", 7.0, 8.99),
        ("critical", 9.0, 10.0),
    )

    # Rapor ureticisini bagimli oldugu zafiyet deposuyla baslatir
    def __init__(self, repository):
        if repository is None:
            raise ValueError("VulnerabilityReportGenerator icin gecerli bir repository gereklidir.")
        self._repository = repository

    # Zafiyet deposunun genel durum, onem ve oncelik ozetini sozluk olarak uretir
    def build_executive_summary(self) -> dict:
        vulns = self._repository.get_all()
        if not vulns:
            raise VulnerabilityReportError("Rapor olusturmak icin depoda en az bir zafiyet kaydi olmalidir.")
        priorities = [vuln.calculate_priority_score() for vuln in vulns]
        overdue_count = sum(1 for vuln in vulns if vuln.is_overdue())
        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "total_vulnerabilities": len(vulns),
            "overdue_count": overdue_count,
            "average_priority_score": round(sum(priorities) / len(priorities), 2),
            "max_priority_score": max(priorities),
            "status_breakdown": self.get_status_breakdown(),
            "severity_distribution": self.get_severity_distribution(),
        }

    # Zafiyetleri yasam dongusu durumlarina gore sayar
    def get_status_breakdown(self) -> dict:
        breakdown = {status: 0 for status in VulnerabilityBase.VALID_STATUSES}
        for vuln in self._repository.get_all():
            breakdown[vuln.status] = breakdown.get(vuln.status, 0) + 1
        return breakdown

    # Zafiyetleri onem puanlarina gore dort siddet bandina ayirir
    def get_severity_distribution(self) -> dict:
        distribution = {band[0]: 0 for band in self.SEVERITY_BANDS}
        for vuln in self._repository.get_all():
            band_name = self.classify_severity_band(vuln.severity_score)
            distribution[band_name] += 1
        return distribution

    # Varlik bazli toplam, acik ve gecikmis zafiyet sayilarini karsilastirir
    def build_asset_vulnerability_summary(self) -> dict:
        grouped: dict[str, list[VulnerabilityBase]] = {}
        for vuln in self._repository.get_all():
            grouped.setdefault(vuln.asset_id, []).append(vuln)
        summary = {}
        for asset_id, items in grouped.items():
            open_count = sum(1 for item in items if item.status in ("open", "in_fix"))
            overdue_count = sum(1 for item in items if item.is_overdue())
            summary[asset_id] = {"total": len(items), "open": open_count, "overdue": overdue_count}
        return summary

    # Acil giderilmesi gereken gecikmis veya yuksek oncelikli acik zafiyetleri listeler
    def get_urgent_vulnerabilities(self, min_priority: float = 75.0) -> list[dict]:
        if isinstance(min_priority, bool) or not isinstance(min_priority, (int, float)):
            raise ValueError("Minimum oncelik esigi sayisal olmalidir.")
        urgent = []
        for vuln in self._repository.get_all():
            score = vuln.calculate_priority_score()
            if vuln.status in ("open", "in_fix") and (vuln.is_overdue() or score >= min_priority):
                urgent.append(
                    {
                        "vuln_id": vuln.vuln_id,
                        "asset_id": vuln.asset_id,
                        "priority_score": score,
                        "overdue": vuln.is_overdue(),
                        "summary": vuln.get_vulnerability_summary(),
                    }
                )
        return sorted(urgent, key=lambda item: item["priority_score"], reverse=True)

    # Zafiyet yonetimi ozet raporunu okunabilir duz metin formatinda olusturur
    def format_text_report(self) -> str:
        summary = self.build_executive_summary()
        lines = [
            "=== ZAFIYET YONETIMI RISK RAPORU ===",
            f"Olusturulma Zamani     : {summary['generated_at']}",
            f"Toplam Zafiyet         : {summary['total_vulnerabilities']}",
            f"Gecikmis Zafiyet       : {summary['overdue_count']}",
            f"Ortalama Oncelik Puani : {summary['average_priority_score']} / 100",
            f"Durum Dagilimi         : {summary['status_breakdown']}",
            f"Siddet Dagilimi        : {summary['severity_distribution']}",
        ]
        return "\n".join(lines)

    # Olusturulan zafiyet ozet raporunu JSON dosyasina aktarir
    def export_report_to_json(self, file_path: str) -> str:
        if not isinstance(file_path, str) or not file_path.strip():
            raise ValueError("Gecerli bir dosya yolu belirtilmelidir.")
        summary = self.build_executive_summary()
        summary["asset_summary"] = self.build_asset_vulnerability_summary()
        path_obj = Path(file_path.strip())
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(summary, file, ensure_ascii=False, indent=2)
        return str(path_obj)

    # Verilen onem puaninin hangi siddet bandina dustugunu belirler
    @classmethod
    def classify_severity_band(cls, score: float) -> str:
        for name, low, high in cls.SEVERITY_BANDS:
            if low <= score <= high:
                return name
        return "critical"