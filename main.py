
from dataclasses import dataclass, field
from enum import Enum
import base64
import re
from datetime import datetime
import math
import json
import pickle
import csv
import sys

# 1. Enum 
class SecurityLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

# 2. Базовий клас
class Credential:
    """Базовий клас, що приймає секрет, валідує його та шифрує."""
    def __init__(self, secret: str, name: str):
        self.name = name
        self.security_level = SecurityLevel.LOW  # За замовчуванням рівень безпеки LOW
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
    
    def get_decrypted_secret(self):
        # Метод для отримання розшифрованого секретуgit add .
        decoded = base64.b64decode(self._secret.encode()).decode()
        return decoded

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
    def __init__(self, secret: str, name: str, url: str, username: str):
        super().__init__(secret, name)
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
    def __init__(self, secret: str, name: str, card_number: str, expiry_date: str):
        super().__init__(secret, name)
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
@dataclass
class Vault:
    """Сховище паролів (структура даних)."""
    owner_name: str
    items: list = field(default_factory=list) 
    auditor: PasswordStrengthAuditor = field(default_factory=PasswordStrengthAuditor)
    max_page_size: int = 2
    def __add__(self, other):
        if not isinstance(other, Vault):
            raise TypeError("Додати можна лише інше сховище паролів!")
        # Створюємо нове сховище, яке об'єднує записи з обох сховищів
        combined_items = self.items + other.items
        print(f"[OpenVault] Об'єднання сховищ користувачів '{self.owner_name}' та '{other.owner_name}'...")
        print(f"-> Кількість записів у першому сховищі: {len(self.items)}")
        print(f"-> Кількість записів у другому сховищі: {len(other.items)}")
        print(f"-> Створено нове сховище. Разом записів: {len(combined_items)}\n")
        return Vault(
            owner_name=f"{self.owner_name} + {other.owner_name}", 
            items=combined_items, 
            max_page_size=self.max_page_size  # Передаємо ліміт у нове сховище
        )
    
    
    def __iter__(self):
        return iter(self.items)
    
    def get_threats(self):
        return SecurityThreatScanner(self.items)    
    

    def add_credential(self, cred: Credential):
        self.auditor(cred)
        self.items.append(cred)

    def show_all(self):
        print(f"\n--- Vault: {self.owner_name} ---")
        for item in self.items:
            print(item.get_details())

    def generate_pages(self, page_size: int = None):
        """Генератор, який 'ліниво' видає записи порціями, спираючись на ліміт з конфігурації."""
        # Якщо page_size не передано, беремо значення, яке зчитали з JSON
        size = page_size if page_size is not None else self.max_page_size
        for i in range(0, len(self.items), size):
            yield self.items[i:i + size]
    
    def load_config(self, filepath="config.json"):
        """Зчитування конфігурації JSON при старті програми."""
        try:
            with open(filepath, "r", encoding="utf-8") as file:
                config_data = json.load(file)
                # Оновлюємо атрибути менеджера з файлу конфігурації
                self.owner_name = config_data.get("default_owner", self.owner_name)
                self.max_page_size = config_data.get("max_page_size", self.max_page_size)
                print(f" [System] Налаштування JSON успішно завантажено.")
                print(f"          Власник: {self.owner_name} | Ліміт сторінки: {self.max_page_size}")
        except FileNotFoundError:
            print(" [Warning] Файл конфігурації config.json не знайдено. Використовуються стандартні параметри.")

    def save_system_state(self, filepath="system.pkl"):
        """Збереження всього стану менеджера у бінарний файл."""
        with open(filepath, "wb") as f:
            pickle.dump(self, f)
        print(f" [System] Стан системи успішно законсервовано в бінарний файл: {filepath}")

    @staticmethod
    def load_system_state(filepath="system.pkl", default_owner="Vault"):
        """Відновлення стану менеджера з бінарного файлу."""
        try:
            with open(filepath, "rb") as f:
                restored_vault = pickle.load(f)
            print(f" [System] Стан системи успішно відновлено. Об'єктів: {len(restored_vault.items)}")
            return restored_vault
        except FileNotFoundError:
            print(" [Warning] Файл резервної копії не знайдено. Буде створено нове сховище.")
            return Vault(owner_name=default_owner)
        
    def export_to_csv(self, filepath="security_report.csv"):
        """Експорт результатів аудиту безпеки у плоский табличний формат CSV."""
        # Відкриваємо файл з кодуванням utf-16 та роздільником-табуляцією для Excel
        with open(filepath, "w", newline="", encoding="utf-16") as f:
            writer = csv.writer(f, delimiter="\t")
            
            # 1. Записуємо заголовки стовпців
            writer.writerow(["Назва запису", "Тип об'єкта", "Рівень безпеки"])
            
            # 2. Пробігаємося по колекції та витягуємо плоскі дані
            for item in self.items:
                # Визначаємо зрозумілий текстовий тип для звіту за допомогою isinstance
                if isinstance(item, WebAccount):
                    item_type = "Веб-акаунт"
                elif isinstance(item, BankCard):
                    item_type = "Банківська карта"
                else:
                    item_type = "Базовий запис"
                
                # Записуємо плоский рядок (всі методи та приховані секрети ігноруються!)
                writer.writerow([item.name, item_type, item.security_level.value])
                
        print(f" [System] Табличний звіт CSV успішно згенеровано: {filepath}")

    def remove_credential(self, name: str) -> bool:
        """Видалення запису за його назвою. Повертає True у разі успіху."""
        for item in self.items:
            if item.name.lower() == name.lower():
                self.items.remove(item)
                return True
        return False

def show_menu():
    """Виведення головного меню системи в консоль."""
    print("\n" + "=" * 40)
    print("         ГОЛОВНЕ МЕНЮ СИСТЕМИ")
    print("=" * 40)
    print("1. Показати всі збережені записи")
    print("2. Додати новий Веб-акаунт")
    print("3. Додати нову Банківську карту")
    print("4. Переглянути записи посторінково")
    print("5. Зберегти стан сховища (Pickle)")
    print("6. Експортувати звіт у CSV")
    print("7. Видалити запис")
    print("0. Безпечний вихід із програми")
    print("=" * 40)
    
if __name__ == "__main__":
    
    # Ініціалізація системи при старті програми
    vault = Vault(owner_name="Vault")
    vault.load_config()
    
    # Спроба завантажити бінарний бекап системи
    backup_vault = Vault.load_system_state(filepath="system.pkl", default_owner=vault.owner_name)
    backup_vault.max_page_size = vault.max_page_size
    vault = backup_vault

    print("\n[System] Інтерактивний менеджер паролів готовий до роботи.")

    # Головний нескінченний цикл CLI-інтерфейсу
    while True:
        show_menu()
        try:
            choice = input("Оберіть дію: ").strip()
            
            match choice:
                case "0":
                    print("\n[Завершення] Гарантоване автозбереження стану перед виходом...")
                    vault.save_system_state()
                    print("Дякуємо, що користувалися нашою системою")
                    sys.exit(0)  # Безпечний вихід із програми
                
                case "1":
                    vault.show_all()

                case "2":
                    name = input("Введіть назву запису: ").strip()
                    secret = input("Введіть секрет (пароль): ").strip()
                    url = input("Введіть URL (https://...): ").strip()
                    username = input("Введіть ім'я користувача: ").strip()
                    try:
                        web_account = WebAccount(secret=secret, name=name, url=url, username=username)
                        vault.add_credential(web_account)
                        print(f"\n[Успіх] Веб-акаунт '{name}' додано до сховища.")
                    except ValueError as e:
                        print(f"\n[Помилка додавання] {e}")

                case "3":
                    name = input("Введіть назву запису: ").strip()
                    secret = input("Введіть CVV (3 цифри): ").strip()
                    card_number = input("Введіть номер карти (16 цифр): ").strip()
                    expiry_date = input("Введіть термін дії (MM/YY): ").strip()
                    try:
                        bank_card = BankCard(secret=secret, name=name, card_number=card_number, expiry_date=expiry_date)
                        vault.add_credential(bank_card)
                        print(f"\n[Успіх] Банківська карта '{name}' додана до сховища.")
                    except ValueError as e:
                        print(f"\n[Помилка додавання] {e}")

                case "4":
                    print("\n[Посторінковий перегляд записів]")
                    for page_number, page in enumerate(vault.generate_pages(), start=1):
                        print(f"\n--- Сторінка {page_number} ---")
                        for item in page:
                            print(item.get_details())
                        input("\nНатисніть Enter для перегляду наступної сторінки...")
                case "5":
                    vault.save_system_state()

                case "6":
                    vault.export_to_csv()

                case "7":
                    name_to_remove = input("Введіть назву запису для видалення: ").strip()
                    if vault.remove_credential(name_to_remove):
                        print(f"\n[Успіх] Запис '{name_to_remove}' успішно видалено зі сховища.")
                    else:
                        print(f"\n[Помилка] Запис '{name_to_remove}' не знайдено у сховищі.")

                case _:
                    print("\n[Увага] Невідома команда! Будь ласка, оберіть пункт від 0 до 6.")
                    
        except ValueError as e:
            print(f"\n [Помилка введення даних]: {e}")
            print("Спробуйте виконати дію знову, будьте уважні.")
        except Exception as e:
            print(f"\n [Критична помилка інтерфейсу]: {e}")

