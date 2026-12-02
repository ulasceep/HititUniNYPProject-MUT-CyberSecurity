from abc import ABC, abstractmethod
from datetime import datetime


# Kurumdaki siber guvenlik olaylari icin soyut temel sinif
class IncidentBase(ABC):
    VALID_STATUSES = ("new", "investigating", "contained", "closed")
    VALID_PRIORITIES = ("low", "medium", "high", "critical")

    # Olay nesnesinin temel alanlarini dogrulayarak baslatir
    def __init__(self, incident_id: str, asset_id: str, description: str, priority: str = "medium", opened_at: str = None, closed_at: str = None, status: str = "new"):
        if not self.is_valid_id(incident_id):
            raise ValueError("Gecersiz olay ID formati.")
        if not self.is_valid_id(asset_id):
            raise ValueError("Gecersiz varlik ID formati.")
        self._incident_id = incident_id.strip()
        self._asset_id = asset_id.strip()
        self.description = description
        self.priority = priority
        self.opened_at = opened_at if opened_at else datetime.now().isoformat(timespec="seconds")
        self.closed_at = closed_at
        self.status = status

    # Olayin benzersiz kimlik bilgisini dondurur
    @property
    def incident_id(self) -> str:
        return self._incident_id

    # Olayin iliskili oldugu varlik kimligini dondurur
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Olay aciklamasini dondurur
    @property
    def description(self) -> str:
        return self._description

    # Olay aciklamasini en az 5 karakter olacak sekilde dogrular
    @description.setter
    def description(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 5:
            raise ValueError("Olay aciklamasi en az 5 karakter olmalidir.")
        self._description = value.strip()

    # Olayin oncelik seviyesini dondurur
    @property
    def priority(self) -> str:
        return self._priority

    # Olay onceligini gecerli oncelik listesine gore dogrulayarak atar
    @priority.setter
    def priority(self, value: str) -> None:
        normalized = str(value).strip().lower()
        if normalized not in self.VALID_PRIORITIES:
            raise ValueError(f"Gecersiz olay onceligi: {value}")
        self._priority = normalized

    # Olayin acilis zaman damgasini dondurur
    @property
    def opened_at(self) -> str:
        return self._opened_at

    # Acilis zamanini gecerli ISO tarih-saat formatina gore dogrular
    @opened_at.setter
    def opened_at(self, value: str) -> None:
        if not self.validate_timestamp(value):
            raise ValueError("Acilis zamani gecerli ISO formatinda (YYYY-AA-GGTHH:MM:SS) olmalidir.")
        self._opened_at = value.strip()

    # Olayin kapanis zaman damgasini dondurur
    @property
    def closed_at(self) -> str:
        return self._closed_at

    # Kapanis zamanini None veya acilistan sonra olacak sekilde dogrular
    @closed_at.setter
    def closed_at(self, value: str) -> None:
        if value is None:
            self._closed_at = None
            return
        if not self.validate_timestamp(value):
            raise ValueError("Kapanis zamani gecerli ISO formatinda olmalidir.")
        if datetime.fromisoformat(value.strip()) < datetime.fromisoformat(self._opened_at):
            raise ValueError("Kapanis zamani acilis zamanindan once olamaz.")
        self._closed_at = value.strip()

    # Olayin mevcut durumunu dondurur
    @property
    def status(self) -> str:
        return self._status

    # Olay durumunu izin verilen yasam dongusu degerlerine gore gunceller
    @status.setter
    def status(self, value: str) -> None:
        normalized = str(value).strip().lower()
        if normalized not in self.VALID_STATUSES:
            raise ValueError(f"Gecersiz olay durumu: {value}")
        self._status = normalized

    # Olayi inceleme asamasina (investigating) alir
    def start_investigation(self) -> None:
        if self._status == "closed":
            raise RuntimeError("Kapatilmis olay tekrar incelemeye alinamaz.")
        self._status = "investigating"

    # Olayi kontrol altina alindi (contained) olarak isaretler
    def mark_contained(self) -> None:
        if self._status == "closed":
            raise RuntimeError("Kapatilmis olay kontrol altina alindi durumuna cekilemez.")
        self._status = "contained"

    # Olayi kapatir ve kapanis zaman damgasini kaydeder
    def close_incident(self, closed_at: str = None) -> None:
        if self._status == "closed":
            raise RuntimeError("Olay zaten kapatilmis durumda.")
        self.closed_at = closed_at if closed_at else datetime.now().isoformat(timespec="seconds")
        self._status = "closed"

    # Kapatilmis olayin kac saat acik kaldigini hesaplar
    def get_duration_hours(self) -> float:
        if self._closed_at is None:
            return 0.0
        delta = datetime.fromisoformat(self._closed_at) - datetime.fromisoformat(self._opened_at)
        return round(delta.total_seconds() / 3600.0, 2)

    # Olay nesnesini sozluk yapisina donusturur
    def to_dict(self) -> dict:
        return {
            "incident_id": self._incident_id,
            "asset_id": self._asset_id,
            "description": self._description,
            "priority": self._priority,
            "opened_at": self._opened_at,
            "closed_at": self._closed_at,
            "status": self._status,
        }

    # Sozluk verisinden yeni bir olay sinifi ornegi uretir
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            priority=data.get("priority", "medium"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )

    # Sistemde tanimli gecerli olay onceliklerini dondurur
    @classmethod
    def get_valid_priorities(cls) -> tuple:
        return cls.VALID_PRIORITIES

    # Verilen zaman damgasinin gecerli ISO formatinda oldugunu kontrol eder
    @staticmethod
    def validate_timestamp(ts_str: str) -> bool:
        if not isinstance(ts_str, str):
            return False
        try:
            datetime.fromisoformat(ts_str.strip())
            return True
        except ValueError:
            return False

    # Kimlik degerinin en az 3 karakterli bir metin oldugunu dogrular
    @staticmethod
    def is_valid_id(id_str: str) -> bool:
        return isinstance(id_str, str) and len(id_str.strip()) >= 3

    # Alt siniflarin varlik kritikligine gore olay onceligini hesaplamasini zorunlu kilar
    @abstractmethod
    def calculate_priority(self, asset_criticality: str) -> str:
        pass

    # Alt siniflarin olay ozet metni uretmesini zorunlu kilar
    @abstractmethod
    def get_incident_summary(self) -> str:
        pass