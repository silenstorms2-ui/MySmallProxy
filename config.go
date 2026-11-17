package main

import (
	"bufio"
	"log"
	"os"
	"strings"
)

// Settings хранит конфигурацию прокси-сервера
type Settings struct {
	Port         string   // Порт для прослушивания (например, "3031")
	Mode         string   // Режим работы: "black" или "white"
	AllowedPorts []string // Список разрешённых портов для CONNECT (HTTPS)
}

// loadSettings читает и парсит файл settings.ini
func loadSettings(path string) Settings {
	// 1. Инициализируем значения по умолчанию
	s := Settings{
		Port:         "3031",
		Mode:         "black",
		AllowedPorts: []string{"443"}, // По умолчанию разрешаем туннель только на 443 порт
	}

	file, err := os.Open(path)
	if err != nil {
		log.Printf("Внимание: файл %s не найден, используются настройки по умолчанию", path)
		return s
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])

		switch key {
		case "port":
			s.Port = value
		case "mode":
			value = strings.ToLower(value)
			if value == "black" || value == "white" {
				s.Mode = value
			} else {
				log.Printf("Неизвестный режим '%s'. Используется 'black'", value)
			}
		case "allowed_ports":
			// Если пользователь указал свои порты, заменяем список по умолчанию
			s.AllowedPorts = nil
			ports := strings.Split(value, ",")
			for _, p := range ports {
				p = strings.TrimSpace(p)
				if p != "" {
					s.AllowedPorts = append(s.AllowedPorts, p)
				}
			}
		}
	}

	// ✅ Проверка ошибок сканера
	if err := scanner.Err(); err != nil {
		log.Printf("Ошибка чтения %s: %v", path, err)
	}

	log.Printf("Настройки загружены: порт=%s, режим=%s, разрешенные порты=%v", s.Port, s.Mode, s.AllowedPorts)
	return s
}

// isPortAllowed проверяет, есть ли порт в списке разрешенных
func isPortAllowed(port string, allowed []string) bool {
	if len(allowed) == 0 {
		return true // Если список пуст (на всякий случай) — разрешаем всё
	}
	for _, p := range allowed {
		if p == port {
			return true
		}
	}
	return false
}

// loadDomainList читает TXT-файл и возвращает карту доменов для быстрого поиска
func loadDomainList(path string) map[string]bool {
	list := make(map[string]bool)

	file, err := os.Open(path)
	if err != nil {
		log.Printf("Внимание: файл %s не найден, список пуст", path)
		return list
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		list[line] = true
	}

	if err := scanner.Err(); err != nil {
		log.Printf("Ошибка чтения %s: %v", path, err)
	}

	log.Printf("Загружено записей из %s: %d", path, len(list))
	return list
}
