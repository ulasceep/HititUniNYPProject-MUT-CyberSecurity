from abc import ABC, abstractmethod
from datetime import date, datetime


# Kurum varliklarindaki guvenlik zafiyetleri icin soyut temel sinif
class VulnerabilityBase(ABC):
    VALID_STATUSES = ("open", "in_fix", "fixed", "accepted")

    # Zafiyet nesnesinin temel alanlarini dogrulayarak baslatir
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str = "open"):
        if not self.is_valid_id(vuln_id):
            raise ValueError("Gecersiz zafiyet ID formati.")
        if not self.is_valid_id(asset_id):
            raise ValueError("Gecersiz varlik ID formati.")
        self._vuln_id = vuln_id.strip()
        self._asset_id = asset_id.strip()
        self.title = title
        self.severity_score = severity_score
        self.due_date = due_date
        self.status = status
        self._created_at = datetime.now().isoformat(timespec="seconds")

    # Zafiyetin benzersiz kimlik bilgisini dondurur
    @property
    def vuln_id(self) -> str:
        return self._vuln_id

    # Zafiyetin bagli oldugu varlik kimligini dondurur
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Zafiyet basligini dondurur
    @property
    def title(self) -> str:
        return self._title

    # Zafiyet basligini en az 3 karakter olacak sekilde dogrular
    @title.setter
    def title(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 3:
            raise ValueError("Zafiyet basligi en az 3 karakter olmalidir.")
        self._title = value.strip()

    # Zafiyetin 0-10 arasi onem puanini dondurur
    @property
    def severity_score(self) -> float:
        return self._severity_score

    # Onem puanini 0.0 ile 10.0 arasinda olacak sekilde dogrulayarak atar
    @severity_score.setter
    def severity_score(self, value: float) -> None:
        if not self.validate_severity_score(value):
            raise ValueError("Onem puani 0 ile 10 arasinda sayisal bir deger olmalidir.")
        self._severity_score = round(float(value), 2)

    # Zafiyetin giderilmesi gereken son tarihi dondurur
    @property
    def due_date(self) -> str:
        return self._due_date

    # Son teslim tarihini YYYY-AA-GG formatina gore dogrular
    @due_date.setter
    def due_date(self, value: str) -> None:
        if not self.validate_due_date(value):
            raise ValueError("Son tarih YYYY-AA-GG formatinda gecerli bir tarih olmalidir.")
        self._due_date = value.strip()

    # Zafiyetin mevcut durumunu dondurur
    @property
    def status(self) -> str:
        return self._status

    # Zafiyet durumunu izin verilen durum listesine gore gunceller
    @status.setter
    def status(self, value: str) -> None:
        normalized = str(value).strip().lower()
        if normalized not in self.VALID_STATUSES:
            raise ValueError(f"Gecersiz zafiyet durumu: {value}")
        self._status = normalized

    # Zafiyetin sisteme kaydedilme zamanini dondurur
    @property
    def created_at(self) -> str:
        return self._created_at

    # Zafiyeti giderme surecine (in_fix) alir
    def start_fix(self) -> None:
        if self._status in ("fixed", "accepted"):
            raise RuntimeError("Kapatilmis veya kabul edilmis zafiyet tekrar isleme alinamaz.")
        self._status = "in_fix"

    # Zafiyeti giderildi (fixed) olarak isaretler
    def mark_fixed(self) -> None:
        if self._status == "accepted":
            raise RuntimeError("Kabul edilmis zafiyet dogrudan fixed durumuna cekilemez.")
        self._status = "fixed"

    # Zafiyetin son tarihinin gecip gecmedigini kontrol eder
    def is_overdue(self) -> bool:
        if self._status in ("fixed", "accepted"):
            return False
        target_date = date.fromisoformat(self._due_date)
        return date.today() > target_date

    # Zafiyet nesnesini sozluk yapisina donusturur
    def to_dict(self) -> dict:
        return {
            "vuln_id": self._vuln_id,
            "asset_id": self._asset_id,
            "title": self._title,
            "severity_score": self._severity_score,
            "due_date": self._due_date,
            "status": self._status,
            "created_at": self._created_at,
        }

    # Sozluk verisinden yeni bir zafiyet sinifi ornegi uretir
    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            vuln_id=data["vuln_id"],
            asset_id=data["asset_id"],
            title=data["title"],
            severity_score=data["severity_score"],
            due_date=data["due_date"],
            status=data.get("status", "open"),
        )

    # Sistemde tanimli gecerli zafiyet durumlarini dondurur
    @classmethod
    def get_valid_statuses(cls) -> tuple:
        return cls.VALID_STATUSES

    # Onem puaninin 0 ile 10 arasinda gecerli bir sayi oldugunu dogrular
    @staticmethod
    def validate_severity_score(score) -> bool:
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return False
        return 0.0 <= float(score) <= 10.0

    # Verilen tarih metninin YYYY-AA-GG formatinda gecerli oldugunu kontrol eder
    @staticmethod
    def validate_due_date(date_str: str) -> bool:
        if not isinstance(date_str, str):
            return False
        try:
            date.fromisoformat(date_str.strip())
            return True
        except ValueError:
            return False

    # Kimlik degerinin en az 3 karakterli bir metin oldugunu dogrular
    @staticmethod
    def is_valid_id(id_str: str) -> bool:
        return isinstance(id_str, str) and len(id_str.strip()) >= 3

    # Alt siniflarin zafiyet turune gore oncelik puani hesaplamasini zorunlu kilar
    @abstractmethod
    def calculate_priority_score(self) -> float:
        pass

    # Alt siniflarin zafiyet ozet metni uretmesini zorunlu kilar
    @abstractmethod
    def get_vulnerability_summary(self) -> str:
        pass