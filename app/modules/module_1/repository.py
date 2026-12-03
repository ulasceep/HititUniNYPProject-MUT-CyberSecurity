import json
from pathlib import Path
from app.modules.module_1.base import AssetBase
from app.modules.module_1.implementations import ServerAsset, WorkstationAsset, NetworkDeviceAsset


# Varlik verilerinin bellekte ve JSON dosyasinda yonetildigi repository sinifi
class AssetRepository:
    ASSET_TYPE_MAP = {
        "server": ServerAsset,
        "workstation": WorkstationAsset,
        "network_device": NetworkDeviceAsset,
    }

    # Repository nesnesini bos veri sozlugu ve istege bagli dosya yoluyla baslatir
    def __init__(self, storage_path: str = None):
        self._assets: dict[str, AssetBase] = {}
        self._storage_path = storage_path

    # Envantere yeni bir varlik ekler ve ID ile IP cakismalarini kontrol eder
    def add(self, asset: AssetBase) -> None:
        if not isinstance(asset, AssetBase):
            raise TypeError("Sadece AssetBase turevi nesneler eklenebilir.")
        if asset.asset_id in self._assets:
            raise ValueError(f"Bu varlik ID zaten kayitli: {asset.asset_id}")
        if self.get_by_ip(asset.ip_address) is not None:
            raise ValueError(f"Bu IP adresi baska bir varlikta kayitli: {asset.ip_address}")
        self._assets[asset.asset_id] = asset

    # Verilen ID'ye sahip varligi envanterden siler ve silinen nesneyi dondurur
    def delete(self, asset_id: str) -> AssetBase:
        key = str(asset_id).strip()
        if key not in self._assets:
            raise KeyError(f"Silinecek varlik bulunamadi: {key}")
        return self._assets.pop(key)

    # Mevcut bir varligin kaydini gunceller ve IP cakismasi olmadigini dogrular
    def update(self, asset: AssetBase) -> None:
        if not isinstance(asset, AssetBase):
            raise TypeError("Sadece AssetBase turevi nesneler guncellenebilir.")
        if asset.asset_id not in self._assets:
            raise KeyError(f"Guncellenecek varlik bulunamadi: {asset.asset_id}")
        existing_ip_owner = self.get_by_ip(asset.ip_address)
        if existing_ip_owner is not None and existing_ip_owner.asset_id != asset.asset_id:
            raise ValueError(f"Bu IP adresi baska bir varlikta kullaniliyor: {asset.ip_address}")
        self._assets[asset.asset_id] = asset

    # Verilen ID'ye sahip varligi dondurur, yoksa None verir
    def get_by_id(self, asset_id: str):
        if not isinstance(asset_id, str):
            return None
        return self._assets.get(asset_id.strip())

    # Verilen IP adresine sahip varligi arar ve bulursa dondurur
    def get_by_ip(self, ip_address: str):
        if not isinstance(ip_address, str):
            return None
        target = ip_address.strip()
        for asset in self._assets.values():
            if asset.ip_address == target:
                return asset
        return None

    # Envanterdeki tum varliklari liste olarak dondurur
    def get_all(self) -> list:
        return list(self._assets.values())

    # Belirtilen kritiklik duzeyine sahip varliklari filtreler
    def filter_by_criticality(self, criticality: str) -> list:
        normalized = str(criticality).strip().lower()
        if normalized not in AssetBase.VALID_CRITICALITIES:
            raise ValueError(f"Gecersiz kritiklik filtresi: {criticality}")
        return [asset for asset in self._assets.values() if asset.criticality == normalized]

    # Belirtilen duruma sahip varliklari filtreler
    def filter_by_status(self, status: str) -> list:
        normalized = str(status).strip().lower()
        if normalized not in AssetBase.VALID_STATUSES:
            raise ValueError(f"Gecersiz durum filtresi: {status}")
        return [asset for asset in self._assets.values() if asset.status == normalized]

    # Belirtilen sorumlu birime ait varliklari buyuk-kucuk harf duyarsiz filtreler
    def filter_by_unit(self, owner_unit: str) -> list:
        if not isinstance(owner_unit, str) or not owner_unit.strip():
            raise ValueError("Birim filtresi bos birakilamaz.")
        target = owner_unit.strip().lower()
        return [asset for asset in self._assets.values() if asset.owner_unit.lower() == target]

    # Verilen ID'ye sahip varligin envanterde olup olmadigini kontrol eder
    def exists(self, asset_id: str) -> bool:
        return isinstance(asset_id, str) and asset_id.strip() in self._assets

    # Envanterdeki toplam varlik sayisini dondurur
    def count(self) -> int:
        return len(self._assets)

    # Envanterdeki tum kayitlari bellekten temizler
    def clear(self) -> None:
        self._assets.clear()

    # Envanterdeki tum varliklari belirtilen JSON dosyasina kaydeder
    def save_to_json(self, file_path: str = None) -> None:
        target_path = file_path or self._storage_path
        if not target_path:
            raise ValueError("Kayit icin gecerli bir JSON dosya yolu belirtilmelidir.")
        payload = [asset.to_dict() for asset in self._assets.values()]
        path_obj = Path(target_path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)

    # JSON dosyasindaki varlik kayitlarini okuyarak envantere yukler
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
            asset = self._deserialize_asset(record)
            self._assets[asset.asset_id] = asset
            loaded_count += 1
        return loaded_count

    # Sozluk verisini asset_type alanina gore ilgili alt sinif nesnesine donusturur
    @classmethod
    def _deserialize_asset(cls, data: dict) -> AssetBase:
        asset_type = data.get("asset_type")
        asset_cls = cls.ASSET_TYPE_MAP.get(asset_type)
        if asset_cls is None:
            raise ValueError(f"Bilinmeyen varlik turu: {asset_type}")
        return asset_cls.from_dict(data)