from dataclasses import dataclass, field
from enum import Enum
import base64
import re
from datetime import datetime
import math

# 1. Enum 
class SecurityLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

# 2. Базовий клас
class Credential:
    """Базовий клас, що приймає секрет, валідує його та шифрує."""
    def __init__(self, secret: str, name: str, security_level: SecurityLevel):
        self.name = name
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
        # Метод для отримання інформації про запис (назва та рівень безпеки)
        return f"Запис: {self.name} | захист: {self.security_level}"
    
    def __str__(self):
        # Строкове представлення для зручності виводу
        return self.get_details()
    
    def __repr__(self):
        return f"Credential(name='{self.name}', security_level={self.security_level})"
    
    def __enter__(self):
        print(f"Відкрито доступ до секрету '{self.name}'...")
        self.start_time = datetime.now()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        end_time = datetime.now()        
        duration = (end_time - self.start_time).total_seconds()
        print(f"[Security] Сесія тривала: {duration:.2f} сек.")       
        if duration > 5:  # Умовний Time-Out для демонстрації
            print("[Security] Увага! Час сесії вичерпано (Time-Out). Статус: Expired.")
        else:
            print("[Security] Сесію завершено вчасно та безпечно.")            
        if exc_type:
            print(f"[Security] Критична помилка під час сесії: {exc_val}")           
        print("[Security] Безпечне закриття доступу до даних.\n")
        return False

class WebAccount(Credential):
    """Розширений клас для веб-акаунтів, що додає URL та ім'я користувача."""
    def __init__(self, secret: str, name: str, url: str, username: str, security_level: SecurityLevel):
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
    

    def __repr__(self):
        return f"WebAccount(name='{self.name}', security_level={self.security_level}, url='{self.url}', username='{self.username}')"

class BankCard(Credential):
    """Розширений клас для банківських карт, що додає номер карти та термін дії."""
    def __init__(self, secret: str, name: str, card_number: str, expiry_date: str, security_level: SecurityLevel):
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
        # Перевіряємо унікальну умову для карти: рівно 3 цифри
        if not value.isdigit() or len(value) != 3:
            raise ValueError("Секрет для банківської карти (CVV) повинен містити рівно 3 цифри!")
        
        # Якщо все ок, кодуємо в base64 за допомогою fset, як і раніше
        import base64
        encoded = base64.b64encode(value.encode()).decode()
        self._secret = encoded

    def get_details(self):
        # метод get_details для банківської карти, який викликає базову інформацію і додає специфічну для картки
        base_info = super().get_details()
        return f"{base_info} | Карта: **** **** **** {self.card_number[-4:]} (Термін дії: {self.expiry_date})"

    
    def __repr__(self):
        return f"BankCard(name='{self.name}', security_level={self.security_level}, n\
            card_number='**** **** **** {self.card_number[-4:]}', expiry_date='{self.expiry_date}')"


class SecurityThreatScanner:
    """ітератор"""
    
    def __init__(self, credentials_list):
        self._credentials = credentials_list
        self._index = 0

    def __iter__(self):
        return self

    def __next__(self):
        while self._index < len(self._credentials):
            current_item = self._credentials[self._index]
            self._index += 1
            
            if current_item.security_level == SecurityLevel.LOW:
                return current_item
                
        raise StopIteration
@dataclass
class Vault:
    """Сховище паролів (структура даних)."""
    def __add__(self, other):
        if not isinstance(other, Vault):
            raise TypeError("Додати можна лише інше сховище паролів!")
        # Створюємо нове сховище, яке об'єднує записи з обох сховищів
        combined_items = self.items + other.items
        print(f"[OpenVault] Об'єднання сховищ користувачів '{self.owner_name}' та '{other.owner_name}'...")
        print(f"-> Кількість записів у першому сховищі: {len(self.items)}")
        print(f"-> Кількість записів у другому сховищі: {len(other.items)}")
        print(f"-> Створено нове сховище. Разом записів: {len(combined_items)}\n")
        return Vault(owner_name=f"{self.owner_name} + {other.owner_name}", items=combined_items)
    
    def __iter__(self):
        #порядок сортування
        order = [SecurityLevel.LOW, SecurityLevel.MEDIUM, SecurityLevel.HIGH]
        for level in order:
            for item in self.items:
                if item.security_level == level:
                    yield item

    owner_name: str
    # Використовуємо default_factory для створення порожнього списку за замовчуванням
    items: list = field(default_factory=list) 

    def add_credential(self, cred: Credential):
        self.items.append(cred)

    def show_all(self):
        print(f"\n--- Vault: {self.owner_name} ---")
        for item in self.items:
            print(item.get_details())

class PasswordStrengthAuditor:
    '''Клас для аудиту сили паролів та надання рекомендацій щодо покращення безпеки.'''
    def __init__(self):
        self.total_checked = 0
        self.weak_detected = 0
        self.history = []

    def __call__(self, credential: Credential):
        self.total_checked += 1
        return self.evaluate_strength(credential)

    def evaluate_strength(self, credential: Credential):
        secret = credential.get_decrypted_secret()
        num = 0
        has_digit = any(char.isdigit() for char in secret)
        has_alpha = any(char.isalpha() for char in secret)
        has_special = any(not char.isalnum() for char in secret)
        length = len(secret)
        if has_digit:
            num += 10
        if has_alpha:
            num += 21
        if has_special:
            num += 21
        entropy = length * math.log2(num) if num > 0 else 0

        if entropy < 35:
            verdict = SecurityLevel.LOW
            self.weak_detected += 1
        elif 35 <= entropy < 70:
            verdict = SecurityLevel.MEDIUM
        else:            
            verdict = SecurityLevel.HIGH

        credential.security_level = verdict
        
        self.history.append((credential.name, round(entropy, 2), verdict))

        return verdict

if __name__ == "__main__":
    import time

    # --- 1. Створення тестового сховища та записів ---
    vault = Vault(owner_name="Kostya_Vault")
    
    account_github = WebAccount(
        secret="MySuperSecret123",
        name="GitHub",
        url="https://github.com",
        username="kostya"
    )
    
    card_privat = BankCard(
        secret="999",
        name="Приват",
        card_number="1111222233334444",
        expiry_date="09/28"
    )

    account_test = WebAccount(
        secret="1234567a",
        name="TestSite",
        url="https://test.com",
        username="user"
    )

    vault.add_credential(account_github)
    vault.add_credential(card_privat)
    vault.add_credential(account_test)

    # --- 2. Демонстрація роботи Функтора (Завдання 2) ---
    print("=== Тестування функтора: Аудит сили паролів ===")
    auditor = PasswordStrengthAuditor()

    auditor(account_github)
    auditor(card_privat)
    auditor(account_test)

    print(f"Загалом перевірено записів: {auditor.total_checked}")
    print(f"Виявлено вразливих паролів: {auditor.weak_detected}")
    print("\nЖурнал історії аудиту:")
    for log in auditor.history:
        print(f"-> Запис: {log[0]} | Бали: {log[1]} | Вердикт: {log[2].value}")

    # --- 3. Демонстрація роботи вашого Ітератора з yield (Завдання 3) ---
    print("\n=== Тестування кастомного ітератора (Сортування LOW -> HIGH) ===")
    for item in vault:
        print(f"[{item.security_level.name}] {item.name}")

    # --- 4. Демонстрація роботи Генератора пагінації (Завдання 4) ---
    print("\n=== Тестування лінивого генератора (Пагінація по 2 елементи) ===")
    page_number = 1
    for page in vault.generate_pages(page_size=2):
        print(f"Сторінка {page_number}: {page}")
        page_number += 1