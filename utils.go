package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var pLogger *ProxyLogger
var logErrorCount atomic.Int32

func csvEscape(s string) string {
	if len(s) > 0 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@') {
		s = "'" + s
	}
	return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
}

type ProxyLogger struct {
	mu        sync.Mutex
	file      *os.File
	lineCount int
	maxLines  int
	fileName  string
}

func InitLogger() {
	// ✅ Создаем папку logs, если её не существует
	os.MkdirAll("logs", 0755)

	pLogger = &ProxyLogger{
		maxLines: 5000,
	}
	pLogger.rotate()
}

func (l *ProxyLogger) rotate() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		l.file.Close()
		l.file = nil
	}

	ts := time.Now().Format("2006-01-02_15-04-05")
	// ✅ Сохраняем файл внутри папки logs/
	l.fileName = fmt.Sprintf("logs/proxy_%s.csv", ts)

	f, err := os.OpenFile(l.fileName, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		if logErrorCount.Load() == 0 {
			fmt.Printf("\n⚠️ КРИТИЧЕСКАЯ ОШИБКА: не удалось создать файл лога %s: %v\n", l.fileName, err)
			fmt.Println("   Работа продолжается БЕЗ записи логов.\n")
		}
		logErrorCount.Add(1)
		return
	}

	l.file = f
	l.lineCount = 0
	header := "Timestamp,ClientIP,Hostname,Resource,Result\n"
	l.file.WriteString(header)

	if logErrorCount.Load() > 0 {
		fmt.Println("✅ Запись логов успешно восстановлена.\n")
	}
	logErrorCount.Store(0)
}

func (l *ProxyLogger) Log(clientIP, hostname, resource, result string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		l.rotate()
		if l.file == nil {
			return
		}
	}

	if l.lineCount >= l.maxLines {
		l.rotate()
		if l.file == nil {
			return
		}
	}

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("%s,%s,%s,%s,%s\n",
		csvEscape(timestamp),
		csvEscape(clientIP),
		csvEscape(hostname),
		csvEscape(resource),
		csvEscape(result),
	)

	if _, err := l.file.WriteString(line); err != nil {
		if logErrorCount.Load() == 0 {
			fmt.Printf("\n⚠️ ОШИБКА ЗАПИСИ ЛОГА: %v\n", err)
			fmt.Println("   Продолжаю работу без записи логов.\n")
		}
		logErrorCount.Add(1)
		l.file.Close()
		l.file = nil
		return
	}
	l.lineCount++
}

func (l *ProxyLogger) GetCurrentFile() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fileName
}

func (l *ProxyLogger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}

func getHostname(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err == nil && len(names) > 0 {
		return strings.TrimSuffix(names[0], ".")
	}
	return "unknown"
}
