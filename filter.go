package main

import (
	"strings"
)

// extractDomain извлекает чистое доменное имя из строки ресурса
func extractDomain(resource string) string {
	resource = strings.ToLower(strings.TrimSpace(resource))

	// 1. Убираем протокол, если он есть (http://, https://)
	if idx := strings.Index(resource, "://"); idx != -1 {
		resource = resource[idx+3:]
	}

	// 2. Убираем путь, порт и параметры запроса
	// Ищем первый встречный '/', ':', '?' или '#'
	if idx := strings.IndexAny(resource, "/:?#"); idx != -1 {
		resource = resource[:idx]
	}

	return resource
}

// domainMatchesList проверяет, есть ли домен в списке (с поддержкой wildcard *.domain)
func domainMatchesList(domain string, list map[string]bool) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}

	// 1. Проверяем точное совпадение (например, vk.com)
	if list[domain] {
		return true
	}

	// 2. Проверяем wildcard-совпадения (например, *.vk.com)
	// Разбиваем домен на части: a.b.vk.com -> ["a", "b", "vk", "com"]
	parts := strings.Split(domain, ".")

	// Проходим по всем родительским доменам
	// Для "a.b.vk.com" проверим: "b.vk.com", "vk.com", "com"
	for i := 1; i < len(parts); i++ {
		parentDomain := strings.Join(parts[i:], ".")
		wildcardEntry := "*." + parentDomain

		// Если в списке есть *.parentDomain, значит домен заблокирован/разрешен
		if list[wildcardEntry] {
			return true
		}
	}

	return false
}

// checkFilter принимает решение: ALLOW или BLOCK
func checkFilter(resource string, settings Settings, blackList, whiteList map[string]bool) string {
	domain := extractDomain(resource)

	if settings.Mode == "black" {
		// Режим BLACK: блокируем, если домен ЕСТЬ в черном списке
		if domainMatchesList(domain, blackList) {
			return "BLOCK"
		}
		return "ALLOW"
	}

	// Режим WHITE: блокируем, если домена НЕТ в белом списке
	if domainMatchesList(domain, whiteList) {
		return "ALLOW"
	}
	return "BLOCK"
}
