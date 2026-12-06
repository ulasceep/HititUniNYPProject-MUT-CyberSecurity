import json
from datetime import datetime
from pathlib import Path
from app.modules.module_3.base import IncidentBase


# Olay yonetimi modulu islemlerinde kullanilan temel ozel hata sinifi
class IncidentModuleError(Exception):
    pass


# Olay raporlama surecinde bos depo veya gecersiz veri durumunda firlatilan hata
class IncidentReportError(IncidentModuleError):
    pass


# Guvenlik olaylarina yapilan mudahale adimlarini zaman damgasiyla kaydeden denetim sinifi
class IncidentAuditLog:
    # Denetim kayit listesini bos olarak baslatir
    def __init__(self):
        self._entries: list[dict] = []

    # Belirli bir olay icin yeni bir mudahale kaydi ekler
    def record(self, incident_id: str, action: str, responder: str = "soc_analyst", details: str = "") -> dict:
        if not isinstance(incident_id, str) or len(incident_id.strip()) < 3:
            raise ValueError("Gecersiz olay ID bilgisi.")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("Islem turu bos birakilamaz.")
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "incident_id": incident_id.strip(),
            "action": action.strip().upper(),
            "responder": responder.strip() if isinstance(responder, str) and responder.strip() else "soc_analyst",
            "details": details.strip() if isinstance(details, str) else "",
        }
        self._entries.append(entry)
        return entry

    # Tum denetim kayitlarinin kopyasini dondurur
    def get_all_entries(self) -> list[dict]:
        return list(self._entries)

    # Belirli bir olaya ait tum mudahale kayitlarini filtreler
    def get_entries_by_incident(self, incident_id: str) -> list[dict]:
        target = str(incident_id).strip()
        return [item for item in self._entries if item["incident_id"] == target]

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


# Olay kayitlarindan oncelik dagilimi, cozulme suresi ve yonetici raporlari ureten sinif
class IncidentReportGenerator:
    # Rapor ureticisini bagimli oldugu olay deposuyla baslatir
    def __init__(self, repository):
        if repository is None:
            raise ValueError("IncidentReportGenerator icin gecerli bir repository gereklidir.")
        self._repository = repository

    # Olay deposunun genel durum, oncelik ve cozulme suresi ozetini uretir
    def build_executive_summary(self) -> dict:
        incidents = self._repository.get_all()
        if not incidents:
            raise IncidentReportError("Rapor olusturmak icin depoda en az bir olay kaydi olmalidir.")
        closed = [inc for inc in incidents if inc.status == "closed"]
        avg_hours = round(sum(inc.get_duration_hours() for inc in closed) / len(closed), 2) if closed else 0.0
        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "total_incidents": len(incidents),
            "open_incidents": len(incidents) - len(closed),
            "closed_incidents": len(closed),
            "average_resolution_hours": avg_hours,
            "status_breakdown": self.get_status_breakdown(),
            "priority_distribution": self.get_priority_distribution(),
        }

    # Olaylari yasam dongusu durumlarina gore sayar
    def get_status_breakdown(self) -> dict:
        breakdown = {status: 0 for status in IncidentBase.VALID_STATUSES}
        for incident in self._repository.get_all():
            breakdown[incident.status] = breakdown.get(incident.status, 0) + 1
        return breakdown

    # Olaylari oncelik seviyelerine gore sayar
    def get_priority_distribution(self) -> dict:
        distribution = {prio: 0 for prio in IncidentBase.VALID_PRIORITIES}
        for incident in self._repository.get_all():
            distribution[incident.priority] = distribution.get(incident.priority, 0) + 1
        return distribution

    # Varlik bazli toplam ve acik olay sayilarini karsilastirmali olarak uretir
    def build_asset_incident_summary(self) -> dict:
        grouped: dict[str, list[IncidentBase]] = {}
        for incident in self._repository.get_all():
            grouped.setdefault(incident.asset_id, []).append(incident)
        summary = {}
        for asset_id, items in grouped.items():
            open_count = sum(1 for item in items if item.status != "closed")
            critical_count = sum(1 for item in items if item.priority == "critical")
            summary[asset_id] = {"total": len(items), "open": open_count, "critical": critical_count}
        return summary

    # Acil mudahale gerektiren acik ve kritik/yuksek oncelikli olaylari listeler
    def get_urgent_open_incidents(self) -> list[dict]:
        urgent = []
        for incident in self._repository.filter_open_incidents():
            if incident.priority in ("critical", "high"):
                urgent.append(
                    {
                        "incident_id": incident.incident_id,
                        "asset_id": incident.asset_id,
                        "priority": incident.priority,
                        "status": incident.status,
                        "summary": incident.get_incident_summary(),
                    }
                )
        return sorted(urgent, key=lambda item: 0 if item["priority"] == "critical" else 1)

    # Olay yonetimi ozet raporunu okunabilir duz metin formatinda olusturur
    def format_text_report(self) -> str:
        summary = self.build_executive_summary()
        lines = [
            "=== SIBER GUVENLIK OLAY YONETIMI RAPORU ===",
            f"Olusturulma Zamani      : {summary['generated_at']}",
            f"Toplam Olay             : {summary['total_incidents']}",
            f"Acik / Kapali Olay      : {summary['open_incidents']} / {summary['closed_incidents']}",
            f"Ortalama Cozulme Suresi : {summary['average_resolution_hours']} saat",
            f"Durum Dagilimi          : {summary['status_breakdown']}",
            f"Oncelik Dagilimi        : {summary['priority_distribution']}",
        ]
        return "\n".join(lines)

    # Olusturulan olay ozet raporunu JSON dosyasina aktarir
    def export_report_to_json(self, file_path: str) -> str:
        if not isinstance(file_path, str) or not file_path.strip():
            raise ValueError("Gecerli bir dosya yolu belirtilmelidir.")
        summary = self.build_executive_summary()
        summary["asset_summary"] = self.build_asset_incident_summary()
        path_obj = Path(file_path.strip())
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(summary, file, ensure_ascii=False, indent=2)
        return str(path_obj)