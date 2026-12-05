import json
from datetime import datetime
from pathlib import Path
from app.modules.module_1.base import AssetBase


# Varlik modulu islemlerinde kullanilan temel ozel hata sinifi
class AssetModuleError(Exception):
    pass


# Raporlama surecinde gecersiz veri veya bos envanter durumunda firlatilan hata
class AssetReportError(AssetModuleError):
    pass


# Varliklar uzerinde yapilan kritik islemleri zaman damgasiyla kaydeden denetim sinifi
class AssetAuditLog:
    # Denetim kayit listesini bos olarak baslatir
    def __init__(self):
        self._entries: list[dict] = []

    # Belirli bir varlik icin yeni bir islem kaydi ekler
    def record(self, asset_id: str, action: str, actor: str = "system", details: str = "") -> dict:
        if not isinstance(asset_id, str) or len(asset_id.strip()) < 3:
            raise ValueError("Gecersiz varlik ID bilgisi.")
        if not isinstance(action, str) or not action.strip():
            raise ValueError("Islem turu bos birakilamaz.")
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "asset_id": asset_id.strip(),
            "action": action.strip().upper(),
            "actor": actor.strip() if isinstance(actor, str) and actor.strip() else "system",
            "details": details.strip() if isinstance(details, str) else "",
        }
        self._entries.append(entry)
        return entry

    # Tum denetim kayitlarinin kopyasini dondurur
    def get_all_entries(self) -> list[dict]:
        return list(self._entries)

    # Belirli bir varliga ait tum denetim kayitlarini filtreler
    def get_entries_by_asset(self, asset_id: str) -> list[dict]:
        target = str(asset_id).strip()
        return [item for item in self._entries if item["asset_id"] == target]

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


# Envanter verilerinden risk dagilimi, uyumluluk ve ozet raporlar ureten sinif
class AssetReportGenerator:
    RISK_BANDS = (
        ("low", 0.0, 39.99),
        ("medium", 40.0, 69.99),
        ("high", 70.0, 89.99),
        ("critical", 90.0, 100.0),
    )

    # Rapor ureticisini bagimli oldugu repository nesnesiyle baslatir
    def __init__(self, repository):
        if repository is None:
            raise ValueError("AssetReportGenerator icin gecerli bir repository gereklidir.")
        self._repository = repository

    # Envanterin genel durum ve risk ozetini sozluk olarak uretir
    def build_executive_summary(self) -> dict:
        assets = self._repository.get_all()
        if not assets:
            raise AssetReportError("Rapor olusturmak icin envanterde en az bir varlik olmalidir.")
        scores = [asset.calculate_risk_score() for asset in assets]
        status_counts = {"active": 0, "isolated": 0, "retired": 0}
        for asset in assets:
            status_counts[asset.status] = status_counts.get(asset.status, 0) + 1
        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "total_assets": len(assets),
            "average_risk": round(sum(scores) / len(scores), 2),
            "max_risk": max(scores),
            "min_risk": min(scores),
            "status_breakdown": status_counts,
            "risk_distribution": self.get_risk_distribution(),
        }

    # Varliklari hesaplanan risk puanlarina gore dort risk bandina ayirir
    def get_risk_distribution(self) -> dict:
        distribution = {band[0]: 0 for band in self.RISK_BANDS}
        for asset in self._repository.get_all():
            score = asset.calculate_risk_score()
            band_name = self.classify_risk_band(score)
            distribution[band_name] += 1
        return distribution

    # Envanterdeki tum birimlerin varlik sayisi ve ortalama risk karsilastirmasini uretir
    def build_unit_comparison(self) -> dict:
        unit_groups: dict[str, list[AssetBase]] = {}
        for asset in self._repository.get_all():
            unit_groups.setdefault(asset.owner_unit, []).append(asset)
        report = {}
        for unit, items in unit_groups.items():
            avg_risk = round(sum(item.calculate_risk_score() for item in items) / len(items), 2)
            isolated = sum(1 for item in items if item.status == "isolated")
            report[unit] = {"count": len(items), "isolated": isolated, "average_risk": avg_risk}
        return report

    # Yuksek riskli ve aktif durumdaki oncelikli varlik listesini dondurur
    def get_action_required_assets(self, min_risk: float = 75.0) -> list[dict]:
        if isinstance(min_risk, bool) or not isinstance(min_risk, (int, float)):
            raise ValueError("Minimum risk esigi sayisal olmalidir.")
        flagged = []
        for asset in self._repository.get_all():
            score = asset.calculate_risk_score()
            if asset.status == "active" and score >= min_risk:
                flagged.append({"asset_id": asset.asset_id, "name": asset.name, "unit": asset.owner_unit, "risk_score": score})
        return sorted(flagged, key=lambda item: item["risk_score"], reverse=True)

    # Envanter ozet raporunu okunabilir duz metin formatinda olusturur
    def format_text_report(self) -> str:
        summary = self.build_executive_summary()
        lines = [
            "=== VARLIK ENVANTERI RISK RAPORU ===",
            f"Olusturulma Zamani : {summary['generated_at']}",
            f"Toplam Varlik      : {summary['total_assets']}",
            f"Ortalama Risk      : {summary['average_risk']} / 100",
            f"En Yuksek Risk     : {summary['max_risk']} / 100",
            f"Durum Dagilimi     : {summary['status_breakdown']}",
            f"Risk Dagilimi      : {summary['risk_distribution']}",
        ]
        return "\n".join(lines)

    # Olusturulan yonetici ozet raporunu JSON dosyasina aktarir
    def export_report_to_json(self, file_path: str) -> str:
        if not isinstance(file_path, str) or not file_path.strip():
            raise ValueError("Gecerli bir dosya yolu belirtilmelidir.")
        summary = self.build_executive_summary()
        summary["unit_comparison"] = self.build_unit_comparison()
        path_obj = Path(file_path.strip())
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(summary, file, ensure_ascii=False, indent=2)
        return str(path_obj)

    # Verilen risk puaninin hangi risk bandina dustugunu belirler
    @classmethod
    def classify_risk_band(cls, score: float) -> str:
        for name, low, high in cls.RISK_BANDS:
            if low <= score <= high:
                return name
        return "critical"