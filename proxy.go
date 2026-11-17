package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var validPortRegex = regexp.MustCompile(`^[0-9]+$`)

const (
	CONNECTION_TIMEOUT = 60 * time.Second
	READ_TIMEOUT       = 10 * time.Second
	DIAL_TIMEOUT       = 10 * time.Second
	HEADER_READ_LIMIT  = 16384
	MAX_CONTENT_LENGTH = 50 * 1024 * 1024 // 50 Мегабайт
)

// timeoutConn без мьютекса для максимальной производительности при 1000+ соединениях
type timeoutConn struct {
	conn    net.Conn
	timeout time.Duration
}

func isValidHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, c := range host {
		if c < 32 || c > 126 { // Запрещаем управляющие символы
			return false
		}
	}
	return true
}

func isValidPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	return validPortRegex.MatchString(port)
}

func newTimeoutConn(c net.Conn, timeout time.Duration) *timeoutConn {
	c.SetDeadline(time.Now().Add(timeout))
	return &timeoutConn{conn: c, timeout: timeout}
}

func (tc *timeoutConn) Read(b []byte) (int, error) {
	tc.conn.SetDeadline(time.Now().Add(tc.timeout))
	return tc.conn.Read(b)
}

func (tc *timeoutConn) Write(b []byte) (int, error) {
	tc.conn.SetDeadline(time.Now().Add(tc.timeout))
	return tc.conn.Write(b)
}

func (tc *timeoutConn) Close() error {
	return tc.conn.Close()
}

func handleConnection(conn net.Conn, settings Settings, blackList, whiteList map[string]bool) {
	defer conn.Close()

	clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	tcClient := newTimeoutConn(conn, CONNECTION_TIMEOUT)
	reader := bufio.NewReader(tcClient)

	tcClient.conn.SetReadDeadline(time.Now().Add(READ_TIMEOUT))
	requestLine, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	requestLine = strings.TrimSpace(requestLine)

	var resource string
	isConnect := strings.HasPrefix(requestLine, "CONNECT")

	// 1. Сначала ИЗВЛЕКАЕМ ресурс
	if isConnect {
		parts := strings.Fields(requestLine)
		if len(parts) >= 2 {
			resource = parts[1]
		}
		// ✅ ВАЖНО: Дочитываем и выбрасываем все заголовки CONNECT, чтобы они не попали в TLS-туннель
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
	} else {
		parts := strings.Fields(requestLine)
		if len(parts) >= 2 {
			resource = parts[1]
		}
	}

	if resource == "" {
		return
	}

	// 2. Теперь ВАЛИДИРУЕМ ресурс (защита от инъекций)
	if isConnect {
		parts := strings.Split(resource, ":")
		if len(parts) == 2 {
			targetHost := parts[0]
			targetPort := parts[1]

			if !isValidHost(targetHost) || !isValidPort(targetPort) {
				log.Printf("⛔ [Инъекция] Неверный формат host:port: %s", resource)
				pLogger.Log(clientIP, "unknown", resource, "BLOCK_INJECTION")
				tcClient.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
				return
			}

			if !isPortAllowed(targetPort, settings.AllowedPorts) {
				hostname := "unknown"
				select {
				case h := <-getHostnameAsync(clientIP):
					hostname = h
				case <-time.After(100 * time.Millisecond):
				}
				log.Printf("⛔ [Порт] Запрещено туннелирование на порт %s для %s", targetPort, resource)
				pLogger.Log(clientIP, hostname, resource, "BLOCK_PORT")

				body := "<html><body><h1>403 Forbidden</h1><p>Туннелирование на этот порт запрещено.</p></body></html>"
				response := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				tcClient.Write([]byte(response))
				return
			}
		}
	}

	// 3. Получаем имя хоста и проверяем фильтры
	hostnameChan := getHostnameAsync(clientIP)
	result := checkFilter(resource, settings, blackList, whiteList)

	hostname := "unknown"
	select {
	case h := <-hostnameChan:
		hostname = h
	case <-time.After(1 * time.Second):
	}

	// ✅ Запись в CSV-лог
	pLogger.Log(clientIP, hostname, resource, result)

	if result == "BLOCK" {
		body := "<html><body><h1>403 Forbidden</h1><p>Доступ заблокирован политикой прокси.</p></body></html>"
		response := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		tcClient.Write([]byte(response))
		return
	}

	// 4. Маршрутизация
	if isConnect {
		handleTunnel(tcClient, reader, resource)
	} else {
		handleHTTPProxy(tcClient, reader, requestLine, resource)
	}
}

// Вспомогательная функция для асинхронного DNS, чтобы не загромождать основной код
func getHostnameAsync(ip string) <-chan string {
	ch := make(chan string, 1)
	go func() {
		ch <- getHostname(ip)
	}()
	return ch
}

func handleTunnel(tcClient *timeoutConn, reader *bufio.Reader, targetHost string) {
	targetConn, err := net.DialTimeout("tcp", targetHost, DIAL_TIMEOUT)
	if err != nil {
		log.Printf("❌ [Туннель] Не удалось соединиться с %s: %v", targetHost, err)
		tcClient.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	tcTarget := newTimeoutConn(targetConn, CONNECTION_TIMEOUT)

	_, err = tcClient.Write([]byte("HTTP/1.1 200 Connection Established\r\nConnection: close\r\n\r\n"))
	if err != nil {
		targetConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, err := io.Copy(tcTarget, reader)
		if isRealError(err) {
			log.Printf("⚠️ [Туннель] Клиент -> Сервер: %v (%d байт)", err, n)
		}
		tcTarget.Close()
	}()

	go func() {
		defer wg.Done()
		n, err := io.Copy(tcClient, tcTarget)
		if isRealError(err) {
			log.Printf("⚠️ [Туннель] Сервер -> Клиент: %v (%d байт)", err, n)
		}
		tcClient.Close()
	}()

	wg.Wait()
}

func sanitizeHeader(line string) string {
	var result strings.Builder
	for _, c := range line {
		if c >= 32 && c <= 126 {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func handleHTTPProxy(tcClient *timeoutConn, reader *bufio.Reader, requestLine, resource string) {
	var headers []string
	headerSize := 0

	// 1. Читаем заголовки запроса с лимитом размера (защита от атак огромными заголовками)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		headerSize += len(line)
		if headerSize > HEADER_READ_LIMIT {
			log.Printf("⛔ [HTTP] Превышен лимит размера заголовков от %s", resource)
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break // Пустая строка — конец заголовков
		}
		// ВАЛИДАЦИЯ: санитизация заголовка перед сохранением
		headers = append(headers, sanitizeHeader(line))
	}

	// 2. Извлекаем хост и порт из ресурса
	host := extractDomain(resource)
	port := "80"
	if strings.Contains(resource, ":") && !strings.HasPrefix(resource, "http") {
		h, p, err := net.SplitHostPort(resource)
		if err == nil {
			host = h
			port = p
		}
	}

	// 3. Соединяемся с целевым сервером
	targetConn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), DIAL_TIMEOUT)
	if err != nil {
		log.Printf("❌ [HTTP] Не удалось соединиться с %s: %v", host, err)
		return
	}
	defer targetConn.Close()
	tcTarget := newTimeoutConn(targetConn, CONNECTION_TIMEOUT)

	// 4. Извлекаем путь из URL (заменяем полный URL на относительный путь)
	path := "/"
	if idx := strings.Index(resource, "://"); idx != -1 {
		rest := resource[idx+3:]
		if slashIdx := strings.Index(rest, "/"); slashIdx != -1 {
			path = rest[slashIdx:]
		}
	}

	// 5. Определяем HTTP-метод (GET, POST и т.д.)
	methodParts := strings.Fields(requestLine)
	method := "GET"
	if len(methodParts) > 0 {
		method = methodParts[0]
	}

	// 6. Формируем запрос для целевого сервера
	serverRequest := fmt.Sprintf("%s %s HTTP/1.1\r\n", method, path)
	serverRequest += "Connection: close\r\n" // Принудительно закрываем соединение после ответа

	// 7. Пересылаем заголовки (кроме proxy-connection и connection)
	for _, h := range headers {
		hLower := strings.ToLower(h)
		if strings.HasPrefix(hLower, "proxy-connection") || strings.HasPrefix(hLower, "connection") {
			continue // Игнорируем оригинальные заголовки соединения
		}
		serverRequest += h + "\r\n"
	}
	serverRequest += "\r\n" // Пустая строка — конец заголовков

	// 8. Отправляем запрос серверу
	if _, err := tcTarget.Write([]byte(serverRequest)); err != nil {
		return
	}

	// 9. Извлекаем Content-Length из заголовков
	contentLength := 0
	for _, h := range headers {
		if strings.HasPrefix(strings.ToLower(h), "content-length:") {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) == 2 {
				contentLength, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			}
		}
	}

	// 10. ✅ ЗАЩИТА: Проверяем, не пытается ли клиент выделить слишком много памяти
	if contentLength > MAX_CONTENT_LENGTH {
		log.Printf("⛔ [HTTP] Превышен лимит размера тела запроса: %d байт", contentLength)
		body := "<html><body><h1>413 Payload Too Large</h1><p>Размер запроса превышает допустимый лимит.</p></body></html>"
		response := fmt.Sprintf("HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		tcClient.Write([]byte(response))
		return
	}

	// 11. Пересылаем тело запроса (если есть)
	if contentLength > 0 {
		buf := make([]byte, contentLength)
		if _, err := io.ReadFull(reader, buf); err == nil {
			tcTarget.Write(buf)
		}
	}

	// 12. Читаем ответ от сервера и пересылаем клиенту
	io.Copy(tcClient, tcTarget)
}

func isRealError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if msg == "EOF" || strings.Contains(msg, "use of closed network connection") {
		return false
	}
	return true
}
