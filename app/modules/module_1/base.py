from abc import ABC, abstractmethod
from datetime import datetime


# Kurumdaki tum bilisim varliklari icin soyut temel sinif
class AssetBase(ABC):
    VALID_CRITICALITIES = ("low", "medium", "high")
    VALID_STATUSES = ("active", "isolated", "retired")

    # Varlik nesnesinin temel ozelliklerini dogrulayarak baslatir
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str = "medium", status: str = "active"):
        if not self.is_valid_asset_id(asset_id):
            raise ValueError("Gecersiz varlik ID formati.")
        self._asset_id = asset_id.strip()
        self.name = name
        self.ip_address = ip_address
        self.owner_unit = owner_unit
        self.criticality = criticality
        self.status = status
        self._created_at = datetime.now().isoformat(timespec="seconds")

    # Varligin benzersiz kimlik bilgisini dondurur
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Varlik adini dondurur
    @property
    def name(self) -> str:
        return self._name

    # Varlik adini bos olmayacak sekilde gunceller
    @name.setter
    def name(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 2:
            raise ValueError("Varlik adi en az 2 karakter olmalidir.")
        self._name = value.strip()

    # Varligin IP adresini dondurur
    @property
    def ip_address(self) -> str:
        return self._ip_address

    # IP adresini IPv4 formatina gore dogrulayarak atar
    @ip_address.setter
    def ip_address(self, value: str) -> None:
        if not self.validate_ip(value):
            raise ValueError(f"Gecersiz IP adresi formati: {value}")
        self._ip_address = value.strip()

    # Varligin ait oldugu birimi dondurur
    @property
    def owner_unit(self) -> str:
        return self._owner_unit

    # Sorumlu birim bilgisini dogrulayarak gunceller
    @owner_unit.setter
    def owner_unit(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Sorumlu birim alani bos birakilamaz.")
        self._owner_unit = value.strip()

    # Varligin kritiklik duzeyini dondurur
    @property
    def criticality(self) -> str:
        return self._criticality

    # Kritiklik duzeyini izin verilen degerlerle sinirlayarak atar
    @criticality.setter
    def criticality(self, value: str) -> None:
        normalized = str(value).strip().lower()
        if normalized not in self.VALID_CRITICALITIES:
            raise ValueError(f"Gecersiz kritiklik duzeyi: {value}")
        self._criticality = normalized

    # Varligin mevcut durumunu dondurur
    @property
    def status(self) -> str:
        return self._status

    # Varlik durumunu gecerli durum listesine gore gunceller
    @status.setter
    def status(self, value: str) -> None:
        normalized = str(value).strip().lower()
        if normalized not in self.VALID_STATUSES:
            raise ValueError(f"Gecersiz varlik durumu: {value}")
        self._status = normalized

    # Varligin olusturulma zaman damgasini dondurur
    @property
    def created_at(self) -> str:
        return self._created_at

    # Varligi guvenlik amaciyla agdan izole durumuna alir
    def isolate(self) -> None:
        if self._status == "retired":
            raise RuntimeError("Emekli edilmis varlik izole edilemez.")
        self._status = "isolated"

    # Izole edilmis varligi tekrar aktif duruma getirir
    def activate(self) -> None:
        if self._status == "retired":
            raise RuntimeError("Emekli edilmis varlik yeniden aktif edilemez.")
        self._status = "active"

    # Varlik nesnesini sozluk yapisina donusturur
    def to_dict(self) -> dict:
        return {
            "asset_id": self._asset_id,
            "name": self._name,
            "ip_address": self._ip_address,
            "owner_unit": self._owner_unit,
            "criticality": self._criticality,
            "status": self._status,
            "created_at": self._created_at,
        }

    # Verilen sozlukten sinif ornegi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            asset_id=data["asset_id"],
            name=data["name"],
            ip_address=data["ip_address"],
            owner_unit=data["owner_unit"],
            criticality=data.get("criticality", "medium"),
            status=data.get("status", "active"),
        )

    # Sistemde tanimli gecerli kritiklik seviyelerini dondurur
    @classmethod
    def get_valid_criticalities(cls) -> tuple:
        return cls.VALID_CRITICALITIES

    # Verilen metnin gecerli bir IPv4 adresi olup olmadigini kontrol eder
    @staticmethod
    def validate_ip(ip_str: str) -> bool:
        if not isinstance(ip_str, str):
            return False
        parts = ip_str.strip().split(".")
        if len(parts) != 4:
            return False
        for part in parts:
            if not part.isdigit():
                return False
            num = int(part)
            if num < 0 or num > 255 or (len(part) > 1 and part.startswith("0")):
                return False
        return True

    # Varlik ID degerinin bos olmadigini ve en az 3 karakter icerdigini dogrular
    @staticmethod
    def is_valid_asset_id(asset_id: str) -> bool:
        return isinstance(asset_id, str) and len(asset_id.strip()) >= 3

    # Alt siniflarin kendi ozelliklerine gore risk puani hesaplamasini zorunlu kilar
    @abstractmethod
    def calculate_risk_score(self) -> float:
        pass

    # Alt siniflarin ozet bilgi metni uretmesini zorunlu kilar
    @abstractmethod
    def get_asset_summary(self) -> str:
        pass