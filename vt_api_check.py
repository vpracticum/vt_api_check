"""
=============================================================================
Взаимодействие с API средств защиты информации (СЗИ)
Система: VirusTotal (Антивирусный агрегатор)
Цель: Получение отчета о репутации и статусе безопасности IP-адреса.
=============================================================================

"""

import requests
import json
import os
import sys

# ==================== НАСТРОЙКИ ====================
# Вставьте ваш API-ключ от VirusTotal сюда, либо задайте переменную окружения VT_API_KEY
API_KEY = os.getenv("VT_API_KEY", "YOUR_API_KEY") 

# Целевой IP-адрес для проверки (Google Public DNS - безопасный тестовый адрес)
TARGET_IP = "8.8.8.8"

# Endpoint API VirusTotal v3 для получения информации об IP-адресе
API_URL = f"https://www.virustotal.com/api/v3/ip_addresses/{TARGET_IP}"
# ===================================================

def main():
    # Проверка наличия API-ключа
    if API_KEY == "YOUR_API_KEY":
        print("ОШИБКА: Не указан API-ключ!")
        print("Пожалуйста, вставьте ваш ключ в переменную API_KEY в коде скрипта")
        print("или задайте переменную окружения VT_API_KEY.")
        sys.exit(1)

    # Заголовки для авторизации по API-ключу
    headers = {
        "x-apikey": API_KEY,
        "Accept": "application/json"
    }

    print(f"[*] Отправка запроса к API VirusTotal для IP: {TARGET_IP}...")

    try:
        # Выполнение GET-запроса к API
        response = requests.get(API_URL, headers=headers, timeout=10)
        
        # Проверка кода ответа HTTP
        if response.status_code == 200:
            # Парсинг JSON-ответа
            data = response.json()
            
            # Красивый вывод JSON в консоль
            print("\n[+] Успешно получен ответ от API (статус 200 OK):")
            print(json.dumps(data, indent=4, ensure_ascii=False))
            
            # Сохранение JSON-ответа в файл (требуется по заданию)
            output_filename = "vt_report.json"
            with open(output_filename, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
                
            print(f"\n[+] Результат успешно сохранен в файл: {output_filename}")
            
            # Краткая сводка по результатам сканирования (статус)
            attributes = data.get("data", {}).get("attributes", {})
            last_analysis_stats = attributes.get("last_analysis_stats", {})
            print("\n--- КРАТКИЙ СТАТУС СКанирования (Сводка) ---")
            print(f"Вредоносных вердиктов (malicious): {last_analysis_stats.get('malicious', 0)}")
            print(f"Подозрительных (suspicious):       {last_analysis_stats.get('suspicious', 0)}")
            print(f"Безопасных (harmless):             {last_analysis_stats.get('harmless', 0)}")
            print("--------------------------------------------")

        elif response.status_code == 401:
            print("ОШИБКА 401: Неверный API-ключ. Проверьте правильность ввода.")
        elif response.status_code == 429:
            print("ОШИБКА 429: Превышен лимит запросов к API. Попробуйте позже.")
        else:
            print(f"ОШИБКА: API вернул код состояния {response.status_code}")
            print(f"Текст ошибки: {response.text}")

    except requests.exceptions.RequestException as e:
        print(f"ОШИБКА СЕТИ: Не удалось подключиться к API. Детали: {e}")

if __name__ == "__main__":
    main()