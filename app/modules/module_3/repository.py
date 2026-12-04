import json
from pathlib import Path
from app.modules.module_3.base import IncidentBase
from app.modules.module_3.implementations import MalwareIncident, PhishingIncident, UnauthorizedAccessIncident


# Guvenlik olaylarinin bellekte ve JSON dosyasinda yonetildigi repository sinifi
class IncidentRepository:
    INCIDENT_TYPE_MAP = {
        "malware": MalwareIncident,
        "phishing": PhishingIncident,
        "unauthorized_access": UnauthorizedAccessIncident,
    }

    # Repository nesnesini bos veri sozlugu ve istege bagli dosya yoluyla baslatir
    def __init__(self, storage_path: str = None):
        self._incidents: dict[str, IncidentBase] = {}
        self._storage_path = storage_path

    # Depoya yeni bir olay kaydi ekler ve ID cakismasini engeller
    def add(self, incident: IncidentBase) -> None:
        if not isinstance(incident, IncidentBase):
            raise TypeError("Sadece IncidentBase turevi nesneler eklenebilir.")
        if incident.incident_id in self._incidents:
            raise ValueError(f"Bu olay ID zaten kayitli: {incident.incident_id}")
        self._incidents[incident.incident_id] = incident

    # Verilen ID'ye sahip olay kaydini siler ve silinen nesneyi dondurur
    def delete(self, incident_id: str) -> IncidentBase:
        key = str(incident_id).strip()
        if key not in self._incidents:
            raise KeyError(f"Silinecek olay bulunamadi: {key}")
        return self._incidents.pop(key)

    # Mevcut bir olay kaydini gunceller
    def update(self, incident: IncidentBase) -> None:
        if not isinstance(incident, IncidentBase):
            raise TypeError("Sadece IncidentBase turevi nesneler guncellenebilir.")
        if incident.incident_id not in self._incidents:
            raise KeyError(f"Guncellenecek olay bulunamadi: {incident.incident_id}")
        self._incidents[incident.incident_id] = incident

    # Verilen ID'ye sahip olayi dondurur, yoksa None verir
    def get_by_id(self, incident_id: str):
        if not isinstance(incident_id, str):
            return None
        return self._incidents.get(incident_id.strip())

    # Depodaki tum olay kayitlarini liste olarak dondurur
    def get_all(self) -> list:
        return list(self._incidents.values())

    # Belirli bir varliga (asset_id) bagli tum olaylari filtreler
    def filter_by_asset(self, asset_id: str) -> list:
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise ValueError("Varlik ID filtresi bos birakilamaz.")
        target = asset_id.strip()
        return [inc for inc in self._incidents.values() if inc.asset_id == target]

    # Belirtilen duruma sahip olaylari filtreler
    def filter_by_status(self, status: str) -> list:
        normalized = str(status).strip().lower()
        if normalized not in IncidentBase.VALID_STATUSES:
            raise ValueError(f"Gecersiz durum filtresi: {status}")
        return [inc for inc in self._incidents.values() if inc.status == normalized]

    # Belirtilen oncelik seviyesine sahip olaylari filtreler
    def filter_by_priority(self, priority: str) -> list:
        normalized = str(priority).strip().lower()
        if normalized not in IncidentBase.VALID_PRIORITIES:
            raise ValueError(f"Gecersiz oncelik filtresi: {priority}")
        return [inc for inc in self._incidents.values() if inc.priority == normalized]

    # Henuz kapatilmamis (closed olmayan) tum aktif olaylari listeler
    def filter_open_incidents(self) -> list:
        return [inc for inc in self._incidents.values() if inc.status != "closed"]

    # Verilen ID'ye sahip olayin kayitli olup olmadigini kontrol eder
    def exists(self, incident_id: str) -> bool:
        return isinstance(incident_id, str) and incident_id.strip() in self._incidents

    # Depodaki toplam olay sayisini dondurur
    def count(self) -> int:
        return len(self._incidents)

    # Depodaki tum olay kayitlarini bellekten temizler
    def clear(self) -> None:
        self._incidents.clear()

    # Tum olay kayitlarini belirtilen JSON dosyasina kaydeder
    def save_to_json(self, file_path: str = None) -> None:
        target_path = file_path or self._storage_path
        if not target_path:
            raise ValueError("Kayit icin gecerli bir JSON dosya yolu belirtilmelidir.")
        payload = [inc.to_dict() for inc in self._incidents.values()]
        path_obj = Path(target_path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)

    # JSON dosyasindaki olay kayitlarini okuyarak depoya yukler
    def load_from_json(self, file_path: str = None) -> int:
        target_path = file_path or self._storage_path
        if not target_path:
            raise ValueError("Okuma icin gecerli bir JSON dosya yolu belirtilmelidir.")
        path_obj = Path(target_path)
        if not path_obj.exists():
            raise FileNotFoundError(f"JSON dosyasi bulunamadi: {target_path}")
        with path_obj.open("r", encoding="utf-8") as file:
            records = json.load(file)
        loaded_count = 0
        for record in records:
            incident = self._deserialize_incident(record)
            self._incidents[incident.incident_id] = incident
            loaded_count += 1
        return loaded_count

    # Sozluk verisini incident_type alanina gore ilgili alt sinif nesnesine donusturur
    @classmethod
    def _deserialize_incident(cls, data: dict) -> IncidentBase:
        incident_type = data.get("incident_type")
        incident_cls = cls.INCIDENT_TYPE_MAP.get(incident_type)
        if incident_cls is None:
            raise ValueError(f"Bilinmeyen olay turu: {incident_type}")
        return incident_cls.from_dict(data)