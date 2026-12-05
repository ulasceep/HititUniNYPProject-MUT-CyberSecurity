from app.modules.module_2.base import VulnerabilityBase


# Yazilim surumlerindeki guvenlik aciklarini temsil eden alt sinif
class SoftwareVulnerability(VulnerabilityBase):
    # Yazilim zafiyetini yazilim adi, surum ve yama bilgisiyle baslatir
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, software_version: str, software_name: str = "Genel Yazilim", patch_available: bool = False, status: str = "open"):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.software_version = software_version
        self.software_name = software_name
        self.patch_available = patch_available

    # Zafiyetin bulundugu yazilim surumunu dondurur
    @property
    def software_version(self) -> str:
        return self._software_version

    # Yazilim surum bilgisini bos olmayacak sekilde dogrular
    @software_version.setter
    def software_version(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Yazilim surumu bos birakilamaz.")
        self._software_version = value.strip()

    # Etkilenen yazilimin adini dondurur
    @property
    def software_name(self) -> str:
        return self._software_name

    # Yazilim adini en az 2 karakter olacak sekilde dogrular
    @software_name.setter
    def software_name(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 2:
            raise ValueError("Yazilim adi en az 2 karakter olmalidir.")
        self._software_name = value.strip()

    # Guvenlik yamasinin hazir olup olmadigini dondurur
    @property
    def patch_available(self) -> bool:
        return self._patch_available

    # Yama durumunu boolean olarak dogrulayarak atar
    @patch_available.setter
    def patch_available(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Yama durumu boolean (True/False) olmalidir.")
        self._patch_available = value

    # Onem puani, yama durumu ve gecikmeye gore yazilim zafiyeti oncelik puanini hesaplar
    def calculate_priority_score(self) -> float:
        if self.status in ("fixed", "accepted"):
            return 0.0
        score = self.severity_score * 10.0
        if not self.patch_available:
            score += 10.0
        if self.is_overdue():
            score += 15.0
        return round(min(100.0, score), 2)

    # Yazilim zafiyetinin ozet metnini uretir
    def get_vulnerability_summary(self) -> str:
        patch_text = "Yama Var" if self.patch_available else "Yama Yok"
        return f"[Yazilim Zafiyeti] {self.vuln_id} (Varlik: {self.asset_id}) | {self.software_name} v{self.software_version} | Puan: {self.severity_score} | {patch_text} | Durum: {self.status}"

    # Yazilim zafiyetini ek alanlariyla birlikte sozluge cevirir
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"vuln_type": "software", "software_version": self.software_version, "software_name": self.software_name, "patch_available": self.patch_available})
        return data

    # Sozluk verisinden yeni bir SoftwareVulnerability nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            vuln_id=data["vuln_id"],
            asset_id=data["asset_id"],
            title=data["title"],
            severity_score=data["severity_score"],
            due_date=data["due_date"],
            software_version=data["software_version"],
            software_name=data.get("software_name", "Genel Yazilim"),
            patch_available=data.get("patch_available", False),
            status=data.get("status", "open"),
        )


# Sistem ve servislerdeki hatali yapilandirma aciklarini temsil eden alt sinif
class ConfigurationVulnerability(VulnerabilityBase):
    # Yapilandirma zafiyetini hatali ayar ve dis erisim bilgisiyle baslatir
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, misconfigured_setting: str, config_file: str = "system.conf", exposes_network: bool = False, status: str = "open"):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.misconfigured_setting = misconfigured_setting
        self.config_file = config_file
        self.exposes_network = exposes_network

    # Hatali yapilandirilmis ayar adini dondurur
    @property
    def misconfigured_setting(self) -> str:
        return self._misconfigured_setting

    # Hatali ayar bilgisini en az 3 karakter olacak sekilde dogrular
    @misconfigured_setting.setter
    def misconfigured_setting(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 3:
            raise ValueError("Hatali ayar bilgisi en az 3 karakter olmalidir.")
        self._misconfigured_setting = value.strip()

    # Yapilandirma dosyasinin adini dondurur
    @property
    def config_file(self) -> str:
        return self._config_file

    # Yapilandirma dosya adini bos olmayacak sekilde dogrular
    @config_file.setter
    def config_file(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Yapilandirma dosyasi adi bos birakilamaz.")
        self._config_file = value.strip()

    # Hatali ayarin agi disariya acip acmadigini dondurur
    @property
    def exposes_network(self) -> bool:
        return self._exposes_network

    # Ag maruziyeti bilgisini boolean olarak dogrulayarak atar
    @exposes_network.setter
    def exposes_network(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Ag maruziyeti durumu boolean olmalidir.")
        self._exposes_network = value

    # Onem puani, ag maruziyeti ve gecikmeye gore yapilandirma zafiyeti onceligini hesaplar
    def calculate_priority_score(self) -> float:
        if self.status in ("fixed", "accepted"):
            return 0.0
        score = self.severity_score * 9.5
        if self.exposes_network:
            score += 18.0
        if self.is_overdue():
            score += 12.0
        return round(min(100.0, score), 2)

    # Yapilandirma zafiyetinin ozet metnini dondurur
    def get_vulnerability_summary(self) -> str:
        net_text = "Aga Acik" if self.exposes_network else "Yerel"
        return f"[Yapilandirma Zafiyeti] {self.vuln_id} (Varlik: {self.asset_id}) | Ayar: {self.misconfigured_setting} ({self.config_file}) | {net_text} | Puan: {self.severity_score} | Durum: {self.status}"

    # Yapilandirma zafiyetini ek alanlariyla birlikte sozluge donusturur
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"vuln_type": "configuration", "misconfigured_setting": self.misconfigured_setting, "config_file": self.config_file, "exposes_network": self.exposes_network})
        return data

    # Sozluk verisinden yeni bir ConfigurationVulnerability nesnesi uretir
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            vuln_id=data["vuln_id"],
            asset_id=data["asset_id"],
            title=data["title"],
            severity_score=data["severity_score"],
            due_date=data["due_date"],
            misconfigured_setting=data["misconfigured_setting"],
            config_file=data.get("config_file", "system.conf"),
            exposes_network=data.get("exposes_network", False),
            status=data.get("status", "open"),
        )


# Zayif veya varsayilan parola kullanan hesaplari temsil eden alt sinif
class WeakPasswordVulnerability(VulnerabilityBase):
    # Zayif parola zafiyetini hesap adi, yetki ve MFA durumuyla baslatir
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, account_name: str, is_privileged: bool = False, mfa_enabled: bool = False, status: str = "open"):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.account_name = account_name
        self.is_privileged = is_privileged
        self.mfa_enabled = mfa_enabled

    # Zayif parolaya sahip hesap adini dondurur
    @property
    def account_name(self) -> str:
        return self._account_name

    # Hesap adini en az 2 karakter olacak sekilde dogrular
    @account_name.setter
    def account_name(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 2:
            raise ValueError("Hesap adi en az 2 karakter olmalidir.")
        self._account_name = value.strip()

    # Hesabin yonetici/yetkili hesap olup olmadigini dondurur
    @property
    def is_privileged(self) -> bool:
        return self._is_privileged

    # Yetkili hesap bilgisini boolean olarak dogrular
    @is_privileged.setter
    def is_privileged(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("Yetkili hesap durumu boolean olmalidir.")
        self._is_privileged = value

    # Hesapta cok faktorlu dogrulama (MFA) aktifligini dondurur
    @property
    def mfa_enabled(self) -> bool:
        return self._mfa_enabled

    # MFA durumunu boolean olarak dogrulayarak atar
    @mfa_enabled.setter
    def mfa_enabled(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("MFA durumu boolean olmalidir.")
        self._mfa_enabled = value

    # Yetkili hesap ve MFA eksikligine gore zayif parola oncelik puanini hesaplar
    def calculate_priority_score(self) -> float:
        if self.status in ("fixed", "accepted"):
            return 0.0
        score = self.severity_score * 9.0
        if self.is_privileged:
            score += 20.0
        if not self.mfa_enabled:
            score += 10.0
        if self.is_overdue():
            score += 10.0
        return round(min(100.0, score), 2)

    # Zayif parola zafiyetinin ozet metnini uretir
    def get_vulnerability_summary(self) -> str:
        priv_text = "Yetkili Hesap" if self.is_privileged else "Standart Hesap"
        mfa_text = "MFA Acik" if self.mfa_enabled else "MFA Kapali"
        return f"[Zayif Parola] {self.vuln_id} (Varlik: {self.asset_id}) | Hesap: {self.account_name} | {priv_text} | {mfa_text} | Puan: {self.severity_score} | Durum: {self.status}"

    # Zayif parola zafiyetini ek alanlariyla birlikte sozluge cevirir
    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({"vuln_type": "weak_password", "account_name": self.account_name, "is_privileged": self.is_privileged, "mfa_enabled": self.mfa_enabled})
        return data

    # Sozluk verisinden yeni bir WeakPasswordVulnerability nesnesi olusturur
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            vuln_id=data["vuln_id"],
            asset_id=data["asset_id"],
            title=data["title"],
            severity_score=data["severity_score"],
            due_date=data["due_date"],
            account_name=data["account_name"],
            is_privileged=data.get("is_privileged", False),
            mfa_enabled=data.get("mfa_enabled", False),
            status=data.get("status", "open"),
        )
# Zafiyet yonetimi is kurallarini ve onceliklendirme islemlerini yuruten servis sinifi
class VulnerabilityService:
    # Servisi zafiyet deposu ve istege bagli varlik deposuyla baslatir
    def __init__(self, repository, asset_repository=None):
        if repository is None:
            raise ValueError("VulnerabilityService icin gecerli bir repository gereklidir.")
        self._repository = repository
        self._asset_repository = asset_repository

    # Yeni bir zafiyet kaydi acar ve varlik deposu bagliysa varligin varligini dogrular
    def report_vulnerability(self, vulnerability: VulnerabilityBase) -> VulnerabilityBase:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise TypeError("Sadece VulnerabilityBase turevi zafiyetler eklenebilir.")
        if self._asset_repository is not None and not self._asset_repository.exists(vulnerability.asset_id):
            raise KeyError(f"Envanterde bulunmayan varliga zafiyet acilamaz: {vulnerability.asset_id}")
        self._repository.add(vulnerability)
        return vulnerability

    # Verilen ID'ye sahip zafiyetin izin verilen alanlarini gunceller
    def update_vulnerability(self, vuln_id: str, **updates) -> VulnerabilityBase:
        vuln = self._get_existing_vulnerability(vuln_id)
        if not updates:
            raise ValueError("Guncelleme icin en az bir alan belirtilmelidir.")
        forbidden_fields = {"vuln_id", "asset_id", "created_at"}
        for field, value in updates.items():
            if field in forbidden_fields:
                raise ValueError(f"Bu alan sonradan guncellenemez: {field}")
            if not hasattr(vuln, field):
                raise AttributeError(f"Zafiyette boyle bir ozellik bulunamadi: {field}")
            setattr(vuln, field, value)
        self._repository.update(vuln)
        return vuln

    # Verilen ID'ye sahip zafiyet kaydini sistemden siler
    def remove_vulnerability(self, vuln_id: str) -> VulnerabilityBase:
        self._get_existing_vulnerability(vuln_id)
        return self._repository.delete(vuln_id)

    # Zafiyeti giderme asamasina (in_fix) alir
    def start_remediation(self, vuln_id: str) -> VulnerabilityBase:
        vuln = self._get_existing_vulnerability(vuln_id)
        vuln.start_fix()
        self._repository.update(vuln)
        return vuln

    # Zafiyeti giderildi (fixed) olarak kapatir
    def mark_as_fixed(self, vuln_id: str) -> VulnerabilityBase:
        vuln = self._get_existing_vulnerability(vuln_id)
        vuln.mark_fixed()
        self._repository.update(vuln)
        return vuln

    # Riskin kurum tarafindan kabul edildigini isaretler (accepted)
    def accept_risk(self, vuln_id: str) -> VulnerabilityBase:
        vuln = self._get_existing_vulnerability(vuln_id)
        if vuln.status == "fixed":
            raise RuntimeError("Giderilmis bir zafiyet risk kabul durumuna cekilemez.")
        vuln.status = "accepted"
        self._repository.update(vuln)
        return vuln

    # Belirli bir varliga ait tum zafiyetleri listeler
    def list_by_asset(self, asset_id: str) -> list:
        return self._repository.filter_by_asset(asset_id)

    # Belirlenen onem puaninin uzerindeki acik zafiyetleri listeler
    def list_high_severity(self, min_score: float = 7.0) -> list:
        high_vulns = self._repository.filter_by_min_severity(min_score)
        return [vuln for vuln in high_vulns if vuln.status in ("open", "in_fix")]

    # Son teslim tarihi gecmis tum acik zafiyetleri dondurur
    def list_overdue_vulnerabilities(self) -> list:
        return self._repository.filter_overdue()

    # Tum zafiyetlerin oncelik puanlarini cok bicimlilik ile hesaplayip siralar
    def get_prioritized_queue(self) -> list:
        active_vulns = [v for v in self._repository.get_all() if v.status in ("open", "in_fix")]
        return sorted(active_vulns, key=lambda item: item.calculate_priority_score(), reverse=True)

    # Tum zafiyetlerin ortalama oncelik puanini cok bicimlilik ile hesaplar
    def calculate_average_priority(self) -> float:
        vulns = self._repository.get_all()
        if not vulns:
            return 0.0
        total = sum(vuln.calculate_priority_score() for vuln in vulns)
        return round(total / len(vulns), 2)

    # Tum zafiyetlerin ozet metinlerini cok bicimlilik ile uretir
    def generate_vulnerability_summaries(self) -> list:
        return [vuln.get_vulnerability_summary() for vuln in self._repository.get_all()]

    # Belirli bir varligin zafiyet istatistiklerini ozet sozluk olarak dondurur
    def get_asset_vulnerability_report(self, asset_id: str) -> dict:
        vulns = self.list_by_asset(asset_id)
        if not vulns:
            return {"asset_id": asset_id, "total": 0, "open_count": 0, "overdue_count": 0, "max_priority": 0.0}
        open_count = sum(1 for v in vulns if v.status in ("open", "in_fix"))
        overdue_count = sum(1 for v in vulns if v.is_overdue())
        max_priority = max(v.calculate_priority_score() for v in vulns)
        return {
            "asset_id": asset_id,
            "total": len(vulns),
            "open_count": open_count,
            "overdue_count": overdue_count,
            "max_priority": max_priority,
        }

    # ID ile zafiyeti bulur, kayitli degilse KeyError firlatir
    def _get_existing_vulnerability(self, vuln_id: str) -> VulnerabilityBase:
        vuln = self._repository.get_by_id(vuln_id)
        if vuln is None:
            raise KeyError(f"Zafiyet bulunamadi: {vuln_id}")
        return vuln