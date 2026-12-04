from app.modules.module_1.base import AssetBase


# Kurum icindeki fiziksel veya sanal sunuculari temsil eden alt sinif
class ServerAsset(AssetBase):
    CRITICALITY_WEIGHTS = {"low": 25.0, "medium": 55.0, "high": 80.0}

    # Sunucu varligini temel alanlar ve sunucuya ozgu bilgilerle baslatir
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, operating_system: str, is_public_facing: bool = False, open_services_count: int = 0, criticality: str = "high", status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.operating_system = operating_system
        self.is_public_facing = is_public_facing
        self.open_services_count = open_services_count

    # Sunucunun isletim sistemi bilgisini dondurur
    @property
    def operating_system(self) -> str:
        return self._operating_system

    # Isletim sistemi adini bos olmayacak sekilde dogrulayarak gunceller
    @operating_system.setter
    def operating_system(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 2:
            raise ValueError("Isletim sistemi bilgisi en az 2 karakter olmalidir.")
        self._operating_system = value.strip()

    # Sunucunun internete acik olup olmadigini dondurur
    @property
    def is_public_facing(self) -> bool:
        return self._is_public_facing

    # Sunucunun dis ag erisim durumunu boolean olarak dogrular
    @is_public_facing.setter
    def is_public_facing(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Dis erisim durumu boolean (True/False) olmalidir.")
        self._is_public_facing = value

    # Sunucu uzerinde acik olan servis sayisini dondurur
    @property
    def open_services_count(self) -> int:
        return self._open_services_count

    # Acik servis sayisini negatif olmayacak tamsayi olarak dogrular
    @open_services_count.setter
    def open_services_count(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("Acik servis sayisi 0 veya pozitif bir tamsayi olmalidir.")
        self._open_services_count = value

    # Sunucunun isletim sistemi surumunu guvenli sekilde gunceller
    def update_os(self, new_os: str) -> None:
        self.operating_system = new_os

    # Sunucuyu dis ag erisimine kapatir
    def restrict_external_access(self) -> None:
        self._is_public_facing = False

    # Sunucunun kritiklik, dis erisim ve acik servislerine gore risk puanini hesaplar
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        score = self.CRITICALITY_WEIGHTS[self.criticality]
        if self.is_public_facing:
            score += 15.0
        score += min(self.open_services_count * 2.0, 10.0)
        if self.status == "isolated":
            score -= 20.0
        return round(max(0.0, min(100.0, score)), 2)

    # Sunucu varliginin ozet bilgisini metin olarak uretir
    def get_asset_summary(self) -> str:
        exposure = "Disa Acik" if self.is_public_facing else "Ic Ag"
        return f"[Sunucu] {self.asset_id} - {self.name} ({self.ip_address}) | OS: {self.operating_system} | {exposure} | Durum: {self.status}"

    # Sunucu nesnesini ek alanlariyla birlikte sozluge donusturur
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"asset_type": "server", "operating_system": self.operating_system, "is_public_facing": self.is_public_facing, "open_services_count": self.open_services_count})
        return data

    # Sozluk verisinden yeni bir ServerAsset nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            asset_id=data["asset_id"],
            name=data["name"],
            ip_address=data["ip_address"],
            owner_unit=data["owner_unit"],
            operating_system=data["operating_system"],
            is_public_facing=data.get("is_public_facing", False),
            open_services_count=data.get("open_services_count", 0),
            criticality=data.get("criticality", "high"),
            status=data.get("status", "active"),
        )


# Kurum personelinin kullandigi is istasyonu ve bilgisayarlari temsil eden alt sinif
class WorkstationAsset(AssetBase):
    CRITICALITY_WEIGHTS = {"low": 15.0, "medium": 40.0, "high": 70.0}

    # Is istasyonu varligini kullanici ve guvenlik bilgileriyle baslatir
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, assigned_user: str, antivirus_active: bool = True, disk_encrypted: bool = True, criticality: str = "medium", status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.assigned_user = assigned_user
        self.antivirus_active = antivirus_active
        self.disk_encrypted = disk_encrypted

    # Cihazin atandigi kullanici adini dondurur
    @property
    def assigned_user(self) -> str:
        return self._assigned_user

    # Kullanici adini en az 2 karakter olacak sekilde dogrular
    @assigned_user.setter
    def assigned_user(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 2:
            raise ValueError("Kullanici adi en az 2 karakter olmalidir.")
        self._assigned_user = value.strip()

    # Antivirus korumasinin aktiflik durumunu dondurur
    @property
    def antivirus_active(self) -> bool:
        return self._antivirus_active

    # Antivirus durumunu boolean olarak dogrulayarak atar
    @antivirus_active.setter
    def antivirus_active(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Antivirus durumu boolean olmalidir.")
        self._antivirus_active = value

    # Disk sifreleme durumunu dondurur
    @property
    def disk_encrypted(self) -> bool:
        return self._disk_encrypted

    # Disk sifreleme durumunu boolean olarak dogrulayarak atar
    @disk_encrypted.setter
    def disk_encrypted(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Disk sifreleme durumu boolean olmalidir.")
        self._disk_encrypted = value

    # Is istasyonunu yeni bir personele zimmetler
    def reassign_user(self, new_user: str) -> None:
        self.assigned_user = new_user

    # Antivirus ve disk sifreleme durumuna gore is istasyonu risk puanini hesaplar
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        score = self.CRITICALITY_WEIGHTS[self.criticality]
        if not self.antivirus_active:
            score += 20.0
        if not self.disk_encrypted:
            score += 10.0
        if self.status == "isolated":
            score -= 15.0
        return round(max(0.0, min(100.0, score)), 2)

    # Is istasyonu varliginin ozet bilgisini metin olarak dondurur
    def get_asset_summary(self) -> str:
        av_text = "AV Acik" if self.antivirus_active else "AV Kapali"
        return f"[Is Istasyonu] {self.asset_id} - {self.name} ({self.ip_address}) | Kullanici: {self.assigned_user} | {av_text} | Durum: {self.status}"

    # Is istasyonu nesnesini ek alanlariyla birlikte sozluge cevirir
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"asset_type": "workstation", "assigned_user": self.assigned_user, "antivirus_active": self.antivirus_active, "disk_encrypted": self.disk_encrypted})
        return data

    # Sozluk verisinden yeni bir WorkstationAsset nesnesi uretir
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            asset_id=data["asset_id"],
            name=data["name"],
            ip_address=data["ip_address"],
            owner_unit=data["owner_unit"],
            assigned_user=data["assigned_user"],
            antivirus_active=data.get("antivirus_active", True),
            disk_encrypted=data.get("disk_encrypted", True),
            criticality=data.get("criticality", "medium"),
            status=data.get("status", "active"),
        )


# Router, switch ve guvenlik duvari gibi ag cihazlarini temsil eden alt sinif
class NetworkDeviceAsset(AssetBase):
    CRITICALITY_WEIGHTS = {"low": 20.0, "medium": 50.0, "high": 75.0}

    # Ag cihazi varligini port sayisi ve yazilim bilgileriyle baslatir
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, port_count: int, firmware_version: str = "1.0.0", is_managed: bool = True, criticality: str = "high", status: str = "active"):
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.port_count = port_count
        self.firmware_version = firmware_version
        self.is_managed = is_managed

    # Ag cihazindaki toplam port sayisini dondurur
    @property
    def port_count(self) -> int:
        return self._port_count

    # Port sayisini 1 ile 512 arasinda tamsayi olacak sekilde dogrular
    @port_count.setter
    def port_count(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 512:
            raise ValueError("Port sayisi 1 ile 512 arasinda bir tamsayi olmalidir.")
        self._port_count = value

    # Cihazin firmware surum bilgisini dondurur
    @property
    def firmware_version(self) -> str:
        return self._firmware_version

    # Firmware surum bilgisini bos olmayacak sekilde gunceller
    @firmware_version.setter
    def firmware_version(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Firmware surumu bos birakilamaz.")
        self._firmware_version = value.strip()

    # Cihazin yonetilebilir olup olmadigini dondurur
    @property
    def is_managed(self) -> bool:
        return self._is_managed

    # Yonetilebilirlik bilgisini boolean olarak dogrular
    @is_managed.setter
    def is_managed(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Yonetilebilirlik durumu boolean olmalidir.")
        self._is_managed = value

    # Ag cihazinin firmware surumunu yeni surumle gunceller
    def update_firmware(self, new_version: str) -> None:
        self.firmware_version = new_version

    # Port yogunlugu ve yonetilebilirlik durumuna gore ag cihazi risk puanini hesaplar
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        score = self.CRITICALITY_WEIGHTS[self.criticality]
        if self.port_count > 48:
            score += 10.0
        elif self.port_count > 24:
            score += 5.0
        if not self.is_managed:
            score += 15.0
        if self.status == "isolated":
            score -= 20.0
        return round(max(0.0, min(100.0, score)), 2)

    # Ag cihazi varliginin ozet bilgisini metin olarak dondurur
    def get_asset_summary(self) -> str:
        manage_text = "Yonetilebilir" if self.is_managed else "Yonetilemez"
        return f"[Ag Cihazi] {self.asset_id} - {self.name} ({self.ip_address}) | Port: {self.port_count} | FW: {self.firmware_version} | {manage_text} | Durum: {self.status}"

    # Ag cihazi nesnesini ek alanlariyla birlikte sozluge donusturur
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"asset_type": "network_device", "port_count": self.port_count, "firmware_version": self.firmware_version, "is_managed": self.is_managed})
        return data

    # Sozluk verisinden yeni bir NetworkDeviceAsset nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            asset_id=data["asset_id"],
            name=data["name"],
            ip_address=data["ip_address"],
            owner_unit=data["owner_unit"],
            port_count=data["port_count"],
            firmware_version=data.get("firmware_version", "1.0.0"),
            is_managed=data.get("is_managed", True),
            criticality=data.get("criticality", "high"),
            status=data.get("status", "active"),
        )
# Varlik yonetimi is kurallarini ve raporlama islemlerini yuruten servis sinifi
class AssetService:
    # Servisi bagimli oldugu repository nesnesiyle baslatir
    def __init__(self, repository):
        if repository is None:
            raise ValueError("AssetService icin gecerli bir repository gereklidir.")
        self._repository = repository

    # Envantere yeni bir varlik ekler ve eklenen nesneyi dondurur
    def add_asset(self, asset: AssetBase) -> AssetBase:
        if not isinstance(asset, AssetBase):
            raise TypeError("Sadece AssetBase turevi varliklar eklenebilir.")
        self._repository.add(asset)
        return asset

    # Verilen ID'ye sahip varligin izin verilen alanlarini gunceller
    def update_asset(self, asset_id: str, **updates) -> AssetBase:
        asset = self._get_existing_asset(asset_id)
        if not updates:
            raise ValueError("Guncelleme icin en az bir alan belirtilmelidir.")
        forbidden_fields = {"asset_id", "created_at"}
        for field, value in updates.items():
            if field in forbidden_fields:
                raise ValueError(f"Bu alan sonradan guncellenemez: {field}")
            if not hasattr(asset, field):
                raise AttributeError(f"Varlikta boyle bir ozellik bulunamadi: {field}")
            setattr(asset, field, value)
        self._repository.update(asset)
        return asset

    # Verilen ID'ye sahip varligi envanterden kaldirir
    def remove_asset(self, asset_id: str) -> AssetBase:
        self._get_existing_asset(asset_id)
        return self._repository.delete(asset_id)

    # Guvenlik ihlali durumunda varligi agdan izole eder
    def isolate_asset(self, asset_id: str) -> AssetBase:
        asset = self._get_existing_asset(asset_id)
        asset.isolate()
        self._repository.update(asset)
        return asset

    # Izole edilmis varligi tekrar aktif duruma geri alir
    def restore_asset(self, asset_id: str) -> AssetBase:
        asset = self._get_existing_asset(asset_id)
        asset.activate()
        self._repository.update(asset)
        return asset

    # Kullanimi sonlanan varligi emekli (retired) durumuna alir
    def retire_asset(self, asset_id: str) -> AssetBase:
        asset = self._get_existing_asset(asset_id)
        asset.status = "retired"
        self._repository.update(asset)
        return asset

    # Belirtilen sorumlu birime ait tum varliklari listeler
    def list_by_unit(self, owner_unit: str) -> list:
        return self._repository.filter_by_unit(owner_unit)

    # Kritiklik duzeyi yuksek (high) olan tum varliklari listeler
    def list_critical_assets(self) -> list:
        return self._repository.filter_by_criticality("high")

    # Su anda agdan izole edilmis tum varliklari listeler
    def list_isolated_assets(self) -> list:
        return self._repository.filter_by_status("isolated")

    # Verilen varligin risk puanini cok bicimlilik ile hesaplar
    def calculate_asset_risk(self, asset_id: str) -> float:
        asset = self._get_existing_asset(asset_id)
        return asset.calculate_risk_score()

    # Tum envanterdeki varliklarin ortalama risk puanini cok bicimlilik ile hesaplar
    def calculate_average_risk(self) -> float:
        assets = self._repository.get_all()
        if not assets:
            return 0.0
        total_score = sum(asset.calculate_risk_score() for asset in assets)
        return round(total_score / len(assets), 2)

    # Belirlenen esik degerin uzerinde risk puani tasiyan varliklari dondurur
    def get_highest_risk_assets(self, threshold: float = 70.0) -> list:
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise ValueError("Risk esik degeri sayisal olmalidir.")
        high_risk = [asset for asset in self._repository.get_all() if asset.calculate_risk_score() >= threshold]
        return sorted(high_risk, key=lambda item: item.calculate_risk_score(), reverse=True)

    # Envanterdeki tum varliklarin ozet metinlerini cok bicimlilik ile uretir
    def generate_inventory_summaries(self) -> list:
        return [asset.get_asset_summary() for asset in self._repository.get_all()]

    # Belirli bir birimin varlik sayisi ve risk istatistiklerini raporlar
    def get_unit_risk_report(self, owner_unit: str) -> dict:
        unit_assets = self.list_by_unit(owner_unit)
        if not unit_assets:
            return {"owner_unit": owner_unit, "total_assets": 0, "isolated_count": 0, "average_risk": 0.0}
        isolated_count = sum(1 for asset in unit_assets if asset.status == "isolated")
        avg_risk = round(sum(asset.calculate_risk_score() for asset in unit_assets) / len(unit_assets), 2)
        return {
            "owner_unit": owner_unit,
            "total_assets": len(unit_assets),
            "isolated_count": isolated_count,
            "average_risk": avg_risk,
        }

    # ID ile varligi bulur, kayitli degilse KeyError firlatir
    def _get_existing_asset(self, asset_id: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        if asset is None:
            raise KeyError(f"Varlik bulunamadi: {asset_id}")
        return asset