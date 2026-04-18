from dataclasses import dataclass, field
from enum import Enum
import base64
import re
from datetime import datetime

# 1. Enum 
class SecurityLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

# 2. Базовий клас
class Credential:
    """Базовий клас, що приймає секрет, валідує його та шифрує."""
    def __init__(self, secret: str, name: str, security_level: SecurityLevel):
        self.name = name  # Назва запису (наприклад, "Мій Google" або "Картка Моно")
        self.security_level = security_level
        self.secret = secret

    @property
    def secret(self):
        return self._secret

    @secret.setter
    def secret(self, value: str):
        # Валідація складності
        if len(value) < 4:
            raise ValueError("Секрет занадто короткий!")
        if " " in value:
            raise ValueError(f"Секрет '{self.name}' не може містити пробіли!")

        # Пакування в byte-рядки
        encoded = base64.b64encode(value.encode()).decode()
        self._secret = encoded

    @property
    def security_level(self):
        return self._security_level
    
    @security_level.setter
    # Валідація рівня безпеки
    def security_level(self, value: SecurityLevel):
        if not isinstance(value, SecurityLevel):
            raise ValueError("Невірний рівень безпеки!")
        self._security_level = value

    @property
    def name(self):
        return self._name

    @name.setter
    # Валідація назви
    def name(self, value: str):
        if not value:
            raise ValueError("Назва не може бути порожньою!")
        self._name = value

    def get_decrypted_secret(self) -> str:
        """Повертає розшифрований пароль."""
        # Беремо наш зашифрований _secret, перетворюємо в байти і декодуємо
        decoded_bytes = base64.b64decode(self._secret.encode('utf-8'))
        return decoded_bytes.decode('utf-8')
    
    def get_details(self):
        return f"Запис: {self.name} | захист: {self.security_level}"

class WebAccount(Credential):
    """Розширений клас для веб-акаунтів, що додає URL та ім'я користувача."""
    def __init__(self, secret: str, name: str, security_level: SecurityLevel, url: str, username: str):
        super().__init__(secret, name, security_level)
        self.url = url
        self.username = username
    
    @property
    def url(self):
        return self._url
    
    @url.setter
    # Валідація URL
    def url(self, value: str):
        if not (value.startswith("https://") and value.endswith(".com")) or ' ' in value:
            raise ValueError("URL повинен починатися з https:// і закінчуватися на .com!")
        self._url = value

    @property
    def username(self):
        return self._username
    
    @username.setter
    # Валідація імені користувача
    def username(self, value: str):
        if not value:
            raise ValueError("Ім'я користувача не може бути порожнім!")
        self._username = value

    @Credential.secret.setter
    # Валідація секрету для веб-акаунтів
    def secret(self, value: str):
        # Додаткові вимоги для веб-акаунтів
        if len(value) < 8:
            raise ValueError("Секрет для веб-акаунта повинен бути не менше 8 символів!")
        if " " in value:
            raise ValueError("Секрет для веб-акаунта не може містити пробіли!")
        if not any(char.isdigit() for char in value):
            raise ValueError("Секрет для веб-акаунта повинен містити хоча б одну цифру!")
        if not any(char.isalpha() for char in value):
            raise ValueError("Секрет для веб-акаунта повинен містити хоча б одну літеру!")
        Credential.secret.fset(self, value)

    def get_details(self):
        # визиваємо частину інформації від батьківського класу і додаємо своє
        base_info = super().get_details()
        return f"{base_info} | Веб-сайт: {self.url} (Логін: {self.username})"
    
class BankCard(Credential):
    """Розширений клас для банківських карт, що додає номер карти та термін дії."""
    def __init__(self, secret: str, name: str, security_level: SecurityLevel, card_number: str, expiry_date: str):
        super().__init__(secret, name, security_level)
        self.card_number = card_number
        self.expiry_date = expiry_date
        self.CVV = secret
    
    @property
    def card_number(self):
        return self._card_number
    
    @card_number.setter
    # Валідація номера карти
    def card_number(self, value: str):
        if not value.isdigit() or len(value) != 16:
            raise ValueError("Номер карти повинен містити 16 цифр!")
        self._card_number = value

    @property
    def expiry_date(self):
        return self._expiry_date
    
    @expiry_date.setter
    # Валідація терміну дії
    def expiry_date(self, value: str):
        if not value or ' ' in value:
            raise ValueError("Термін дії не може бути порожнім або містити пробіли!")
        # Перевірка формату MM/YY
        if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", value):
            raise ValueError("Термін дії повинен бути у форматі MM/YY, наприклад 05/27!")
        self._expiry_date = value

    @property
    def CVV(self):
        return self._CVV

    @CVV.setter
    # Валідація CVV
    def CVV(self, value: str):
        if not value.isdigit() or len(value) != 3:
            raise ValueError("CVV повинен містити 3 цифри!")
        self._CVV = value

    @Credential.secret.setter
    def secret(self, value: str):
        # Додаткові вимоги для банківських карт
        if not value.isdigit():
            raise ValueError("Секрет для банківської карти має містити лише цифри!")
        Credential.secret.fset(self, value)

    def get_details(self):
        # метод get_details для банківської карти, який викликає базову інформацію і додає специфічну для картки
        base_info = super().get_details()
        return f"{base_info} | Карта: **** **** **** {self.card_number[-4:]} (Термін дії: {self.expiry_date})"


@dataclass
class Vault:
    """Сховище паролів (структура даних)."""
    owner_name: str
    # Використовуємо default_factory для створення порожнього списку за замовчуванням
    items: list = field(default_factory=list) 

    def add_credential(self, cred: Credential):
        self.items.append(cred)

    def show_all(self):
        print(f"\n--- Vault: {self.owner_name} ---")
        for item in self.items:
            print(item.get_details())

# блок демонстрації
if __name__ == "__main__":
    vault = Vault(owner_name="Іван")

    # Валідний WebAccount
    try:
        print("\nДодавання валідного WebAccount:")
        wa = WebAccount(
            secret="Passw0rd1",
            name="Google",
            security_level=SecurityLevel.HIGH,
            url="https://google.com",
            username="ivanuser"
        )
        vault.add_credential(wa)
        print("WebAccount додано успішно!")
    except ValueError as e:
        print(f"Помилка WebAccount: {e}")

    # Невалідний WebAccount (неправильний url)
    try:
        print("\nСпроба створити WebAccount з невалідним url:")
        wa_bad = WebAccount(
            secret="Passw0rd1",
            name="BadSite",
            security_level=SecurityLevel.LOW,
            url="http://badsite.org",
            username="user"
        )
        vault.add_credential(wa_bad)
    except ValueError as e:
        print(f"Помилка WebAccount: {e}")

    # Валідна BankCard
    try:
        print("\nДодавання валідної BankCard:")
        bc = BankCard(
            secret="123",
            name="Mono",
            security_level=SecurityLevel.MEDIUM,
            card_number="1234567812345678",
            expiry_date="12/29"
        )
        vault.add_credential(bc)
        print("BankCard додано успішно!")
    except ValueError as e:
        print(f"Помилка BankCard: {e}")

    # Архітектурний краш-тест: карта з минулим терміном дії
    try:
        print("\nСпроба створити BankCard з датою у минулому:")
        bc_bad = BankCard(
            secret="123",
            name="OldCard",
            security_level=SecurityLevel.LOW,
            card_number="1234567812345678",
            expiry_date="01/20"
        )
        # перевірка: expiry_date не може бути в минулому
        mm, yy = bc_bad.expiry_date.split('/')
        now = datetime.now()
        card_year = 2000 + int(yy)
        card_month = int(mm)
        if card_year < now.year or (card_year == now.year and card_month < now.month):
            raise ValueError("Термін дії карти не може бути у минулому!")
        vault.add_credential(bc_bad)
    except ValueError as e:
        print(f"Помилка BankCard: {e}")

    print(f"\nУ сховищі '{vault.owner_name}' є {len(vault.items)} записів.")
    vault.show_all()