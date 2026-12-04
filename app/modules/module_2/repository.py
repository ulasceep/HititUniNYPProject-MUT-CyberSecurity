import json
from pathlib import Path
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.implementations import SoftwareVulnerability, ConfigurationVulnerability, WeakPasswordVulnerability


# Zafiyet kayitlarinin bellekte ve JSON dosyasinda yonetildigi repository sinifi
class VulnerabilityRepository:
    VULN_TYPE_MAP = {
        "software": SoftwareVulnerability,
        "configuration": ConfigurationVulnerability,
        "weak_password": WeakPasswordVulnerability,
    }

    # Repository nesnesini bos veri sozlugu ve istege bagli dosya yoluyla baslatir
    def __init__(self, storage_path: str = None):
        self._vulnerabilities: dict[str, VulnerabilityBase] = {}
        self._storage_path = storage_path

    # Depoya yeni bir zafiyet kaydi ekler ve ID cakismasini engeller
    def add(self, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise TypeError("Sadece VulnerabilityBase turevi nesneler eklenebilir.")
        if vulnerability.vuln_id in self._vulnerabilities:
            raise ValueError(f"Bu zafiyet ID zaten kayitli: {vulnerability.vuln_id}")
        self._vulnerabilities[vulnerability.vuln_id] = vulnerability

    # Verilen ID'ye sahip zafiyet kaydini siler ve silinen nesneyi dondurur
    def delete(self, vuln_id: str) -> VulnerabilityBase:
        key = str(vuln_id).strip()
        if key not in self._vulnerabilities:
            raise KeyError(f"Silinecek zafiyet bulunamadi: {key}")
        return self._vulnerabilities.pop(key)

    # Mevcut bir zafiyet kaydini gunceller
    def update(self, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise TypeError("Sadece VulnerabilityBase turevi nesneler guncellenebilir.")
        if vulnerability.vuln_id not in self._vulnerabilities:
            raise KeyError(f"Guncellenecek zafiyet bulunamadi: {vulnerability.vuln_id}")
        self._vulnerabilities[vulnerability.vuln_id] = vulnerability

    # Verilen ID'ye sahip zafiyeti dondurur, yoksa None verir
    def get_by_id(self, vuln_id: str):
        if not isinstance(vuln_id, str):
            return None
        return self._vulnerabilities.get(vuln_id.strip())

    # Depodaki tum zafiyet kayitlarini liste olarak dondurur
    def get_all(self) -> list:
        return list(self._vulnerabilities.values())

    # Belirli bir varliga (asset_id) bagli tum zafiyetleri filtreler
    def filter_by_asset(self, asset_id: str) -> list:
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise ValueError("Varlik ID filtresi bos birakilamaz.")
        target = asset_id.strip()
        return [vuln for vuln in self._vulnerabilities.values() if vuln.asset_id == target]

    # Belirtilen duruma sahip zafiyetleri filtreler
    def filter_by_status(self, status: str) -> list:
        normalized = str(status).strip().lower()
        if normalized not in VulnerabilityBase.VALID_STATUSES:
            raise ValueError(f"Gecersiz durum filtresi: {status}")
        return [vuln for vuln in self._vulnerabilities.values() if vuln.status == normalized]

    # Belirlenen minimum onem puanina esit veya uzerindeki zafiyetleri filtreler
    def filter_by_min_severity(self, min_score: float) -> list:
        if not VulnerabilityBase.validate_severity_score(min_score):
            raise ValueError("Minimum onem puani 0 ile 10 arasinda olmalidir.")
        threshold = float(min_score)
        return [vuln for vuln in self._vulnerabilities.values() if vuln.severity_score >= threshold]

    # Son teslim tarihi gecmis ve henuz kapatilmamis zafiyetleri listeler
    def filter_overdue(self) -> list:
        return [vuln for vuln in self._vulnerabilities.values() if vuln.is_overdue()]

    # Verilen ID'ye sahip zafiyetin kayitli olup olmadigini kontrol eder
    def exists(self, vuln_id: str) -> bool:
        return isinstance(vuln_id, str) and vuln_id.strip() in self._vulnerabilities

    # Depodaki toplam zafiyet sayisini dondurur
    def count(self) -> int:
        return len(self._vulnerabilities)

    # Depodaki tum kayitlari bellekten temizler
    def clear(self) -> None:
        self._vulnerabilities.clear()

    # Tum zafiyet kayitlarini belirtilen JSON dosyasina kaydeder
    def save_to_json(self, file_path: str = None) -> None:
        target_path = file_path or self._storage_path
        if not target_path:
            raise ValueError("Kayit icin gecerli bir JSON dosya yolu belirtilmelidir.")
        payload = [vuln.to_dict() for vuln in self._vulnerabilities.values()]
        path_obj = Path(target_path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        with path_obj.open("w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)

    # JSON dosyasindaki zafiyet kayitlarini okuyarak depoya yukler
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
            vuln = self._deserialize_vulnerability(record)
            self._vulnerabilities[vuln.vuln_id] = vuln
            loaded_count += 1
        return loaded_count

    # Sozluk verisini vuln_type alanina gore ilgili alt sinif nesnesine donusturur
    @classmethod
    def _deserialize_vulnerability(cls, data: dict) -> VulnerabilityBase:
        vuln_type = data.get("vuln_type")
        vuln_cls = cls.VULN_TYPE_MAP.get(vuln_type)
        if vuln_cls is None:
            raise ValueError(f"Bilinmeyen zafiyet turu: {vuln_type}")
        return vuln_cls.from_dict(data)