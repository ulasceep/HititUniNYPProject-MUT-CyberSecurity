from app.modules.module_3.base import IncidentBase


# Zararli yazilim kaynakli guvenlik olaylarini temsil eden alt sinif
class MalwareIncident(IncidentBase):
    CRITICALITY_MAP = {"low": "medium", "medium": "high", "high": "critical"}

    # Zararli yazilim olayini dosya ozeti ve bulasma bilgileriyle baslatir
    def __init__(self, incident_id: str, asset_id: str, description: str, file_hash: str, malware_family: str = "Unknown", is_spreading: bool = False, priority: str = "high", opened_at: str = None, closed_at: str = None, status: str = "new"):
        super().__init__(incident_id, asset_id, description, priority, opened_at, closed_at, status)
        self.file_hash = file_hash
        self.malware_family = malware_family
        self.is_spreading = is_spreading

    # Zararli dosyanin ozet (hash) degerini dondurur
    @property
    def file_hash(self) -> str:
        return self._file_hash

    # Dosya ozet degerini en az 8 karakter olacak sekilde dogrular
    @file_hash.setter
    def file_hash(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 8:
            raise ValueError("Dosya ozeti (hash) en az 8 karakter olmalidir.")
        self._file_hash = value.strip().lower()

    # Zararli yazilim ailesinin adini dondurur
    @property
    def malware_family(self) -> str:
        return self._malware_family

    # Zararli yazilim ailesi bilgisini bos olmayacak sekilde gunceller
    @malware_family.setter
    def malware_family(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Zararli yazilim ailesi bos birakilamaz.")
        self._malware_family = value.strip()

    # Zararlinin ag icinde yayilma durumunu dondurur
    @property
    def is_spreading(self) -> bool:
        return self._is_spreading

    # Yayilma durumunu boolean olarak dogrulayarak atar
    @is_spreading.setter
    def is_spreading(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Yayilma durumu boolean (True/False) olmalidir.")
        self._is_spreading = value

    # Agda yayilma varsa kritik, yoksa varlik kritikligine gore oncelik hesaplar
    def calculate_priority(self, asset_criticality: str) -> str:
        normalized = str(asset_criticality).strip().lower()
        if normalized not in self.CRITICALITY_MAP:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")
        if self.is_spreading:
            self.priority = "critical"
            return self.priority
        self.priority = self.CRITICALITY_MAP[normalized]
        return self.priority

    # Zararli yazilim olayinin ozet metnini uretir
    def get_incident_summary(self) -> str:
        spread_text = "Yayiliyor" if self.is_spreading else "Izole"
        return f"[Malware] {self.incident_id} (Varlik: {self.asset_id}) | Aile: {self.malware_family} | Hash: {self.file_hash[:12]} | {spread_text} | Oncelik: {self.priority} | Durum: {self.status}"

    # Zararli yazilim olayini ek alanlariyla birlikte sozluge cevirir
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"incident_type": "malware", "file_hash": self.file_hash, "malware_family": self.malware_family, "is_spreading": self.is_spreading})
        return data

    # Sozluk verisinden yeni bir MalwareIncident nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            file_hash=data["file_hash"],
            malware_family=data.get("malware_family", "Unknown"),
            is_spreading=data.get("is_spreading", False),
            priority=data.get("priority", "high"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )


# Oltalama (phishing) saldirilarini temsil eden alt sinif
class PhishingIncident(IncidentBase):
    CRITICALITY_MAP = {"low": "low", "medium": "medium", "high": "high"}

    # Oltalama olayini gonderen adresi ve kullanici etkilesimiyle baslatir
    def __init__(self, incident_id: str, asset_id: str, description: str, sender_address: str, clicked_link: bool = False, credentials_compromised: bool = False, priority: str = "medium", opened_at: str = None, closed_at: str = None, status: str = "new"):
        super().__init__(incident_id, asset_id, description, priority, opened_at, closed_at, status)
        self.sender_address = sender_address
        self.clicked_link = clicked_link
        self.credentials_compromised = credentials_compromised

    # Oltalama e-postasinin gonderen adresini dondurur
    @property
    def sender_address(self) -> str:
        return self._sender_address

    # Gonderen adresinin temel e-posta bicimine uydugunu dogrular
    @sender_address.setter
    def sender_address(self, value: str) -> None:
        if not isinstance(value, str) or "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError(f"Gecersiz gonderen e-posta adresi: {value}")
        self._sender_address = value.strip().lower()

    # Kullanicinin zararli baglantiya tiklayip tiklamadigini dondurur
    @property
    def clicked_link(self) -> bool:
        return self._clicked_link

    # Baglanti tiklama bilgisini boolean olarak dogrular
    @clicked_link.setter
    def clicked_link(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Tiklama durumu boolean olmalidir.")
        self._clicked_link = value

    # Kimlik bilgilerinin ele gecirilip gecirilmedigini dondurur
    @property
    def credentials_compromised(self) -> bool:
        return self._credentials_compromised

    # Kimlik bilgisi ihlali durumunu boolean olarak dogrular
    @credentials_compromised.setter
    def credentials_compromised(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Kimlik ihlali durumu boolean olmalidir.")
        self._credentials_compromised = value

    # Kimlik ihlali, tiklama ve varlik kritikligine gore olay onceligini hesaplar
    def calculate_priority(self, asset_criticality: str) -> str:
        normalized = str(asset_criticality).strip().lower()
        if normalized not in self.CRITICALITY_MAP:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")
        if self.credentials_compromised:
            self.priority = "critical"
        elif self.clicked_link and normalized == "high":
            self.priority = "critical"
        elif self.clicked_link:
            self.priority = "high"
        else:
            self.priority = self.CRITICALITY_MAP[normalized]
        return self.priority

    # Oltalama olayinin ozet bilgisini metin olarak dondurur
    def get_incident_summary(self) -> str:
        impact = "Kimlik Ihlali" if self.credentials_compromised else ("Link Tiklandi" if self.clicked_link else "Sadece Raporlandi")
        return f"[Phishing] {self.incident_id} (Varlik: {self.asset_id}) | Gonderen: {self.sender_address} | Etki: {impact} | Oncelik: {self.priority} | Durum: {self.status}"

    # Oltalama olayini ek alanlariyla birlikte sozluge donusturur
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"incident_type": "phishing", "sender_address": self.sender_address, "clicked_link": self.clicked_link, "credentials_compromised": self.credentials_compromised})
        return data

    # Sozluk verisinden yeni bir PhishingIncident nesnesi uretir
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            sender_address=data["sender_address"],
            clicked_link=data.get("clicked_link", False),
            credentials_compromised=data.get("credentials_compromised", False),
            priority=data.get("priority", "medium"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )


# Yetkisiz erisim girisimlerini ve ihlallerini temsil eden alt sinif
class UnauthorizedAccessIncident(IncidentBase):
    CRITICALITY_MAP = {"low": "medium", "medium": "high", "high": "critical"}

    # Yetkisiz erisim olayini kaynak IP ve basarisiz deneme sayisiyla baslatir
    def __init__(self, incident_id: str, asset_id: str, description: str, source_ip: str, failed_attempts: int = 1, privilege_escalated: bool = False, priority: str = "high", opened_at: str = None, closed_at: str = None, status: str = "new"):
        super().__init__(incident_id, asset_id, description, priority, opened_at, closed_at, status)
        self.source_ip = source_ip
        self.failed_attempts = failed_attempts
        self.privilege_escalated = privilege_escalated

    # Erisim girisiminin geldigi kaynak IP adresini dondurur
    @property
    def source_ip(self) -> str:
        return self._source_ip

    # Kaynak IP adresini IPv4 formatina gore dogrular
    @source_ip.setter
    def source_ip(self, value: str) -> None:
        if not self.is_valid_ipv4(value):
            raise ValueError(f"Gecersiz kaynak IP adresi: {value}")
        self._source_ip = value.strip()

    # Basarisiz giris denemesi sayisini dondurur
    @property
    def failed_attempts(self) -> int:
        return self._failed_attempts

    # Basarisiz deneme sayisini negatif olmayacak tamsayi olarak dogrular
    @failed_attempts.setter
    def failed_attempts(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("Basarisiz deneme sayisi 0 veya pozitif bir tamsayi olmalidir.")
        self._failed_attempts = value

    # Yetki yukseltme gerceklesip gerceklesmedigini dondurur
    @property
    def privilege_escalated(self) -> bool:
        return self._privilege_escalated

    # Yetki yukseltme durumunu boolean olarak dogrular
    @privilege_escalated.setter
    def privilege_escalated(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Yetki yukseltme durumu boolean olmalidir.")
        self._privilege_escalated = value

    # Verilen metnin gecerli IPv4 formatinda oldugunu kontrol eder
    @staticmethod
    def is_valid_ipv4(ip_str: str) -> bool:
        if not isinstance(ip_str, str):
            return False
        parts = ip_str.strip().split(".")
        if len(parts) != 4:
            return False
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)

    # Yetki yukseltme ve varlik kritikligine gore olay onceligini hesaplar
    def calculate_priority(self, asset_criticality: str) -> str:
        normalized = str(asset_criticality).strip().lower()
        if normalized not in self.CRITICALITY_MAP:
            raise ValueError(f"Gecersiz varlik kritikligi: {asset_criticality}")
        if self.privilege_escalated or self.failed_attempts >= 50:
            self.priority = "critical"
            return self.priority
        self.priority = self.CRITICALITY_MAP[normalized]
        return self.priority

    # Yetkisiz erisim olayinin ozet bilgisini metin olarak dondurur
    def get_incident_summary(self) -> str:
        esc_text = "Yetki Yukseltildi" if self.privilege_escalated else f"{self.failed_attempts} Deneme"
        return f"[Yetkisiz Erisim] {self.incident_id} (Varlik: {self.asset_id}) | Kaynak IP: {self.source_ip} | {esc_text} | Oncelik: {self.priority} | Durum: {self.status}"

    # Yetkisiz erisim olayini ek alanlariyla birlikte sozluge cevirir
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"incident_type": "unauthorized_access", "source_ip": self.source_ip, "failed_attempts": self.failed_attempts, "privilege_escalated": self.privilege_escalated})
        return data

    # Sozluk verisinden yeni bir UnauthorizedAccessIncident nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            incident_id=data["incident_id"],
            asset_id=data["asset_id"],
            description=data["description"],
            source_ip=data["source_ip"],
            failed_attempts=data.get("failed_attempts", 1),
            privilege_escalated=data.get("privilege_escalated", False),
            priority=data.get("priority", "high"),
            opened_at=data.get("opened_at"),
            closed_at=data.get("closed_at"),
            status=data.get("status", "new"),
        )
    