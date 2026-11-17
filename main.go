package main

import (
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eiannone/keyboard"
	"golang.org/x/time/rate"
)

const (
	MAX_CONNECTIONS        = 1000 // ✅ Добавлен общий лимит подключений
	MAX_CONNECTIONS_PER_IP = 50   // Максимум одновременных соединений с одного IP
	MAX_REQUESTS_PER_MIN   = 300  // Максимум запросов в минуту с одного IP (для rate limiter)
)

var (
	ipConnections sync.Map // map[string]*atomic.Int32 — счётчик соединений на IP
	ipLimiters    sync.Map // map[string]*rate.Limiter — rate limiter на IP
)

var (
	isRunning  atomic.Bool
	isQuitting atomic.Bool
	listener   net.Listener

	connManager struct {
		sync.RWMutex
		connections map[net.Conn]string
	}

	totalConnections atomic.Int32 // Атомарный счётчик без мьютекса
)

func init() {
	connManager.connections = make(map[net.Conn]string)
}

func getIPLimiter(ip string) *rate.Limiter {
	// 300 запросов в минуту = 5 запросов в секунду. Burst = 10 (позволяет короткие всплески)
	limiter, _ := ipLimiters.LoadOrStore(ip, rate.NewLimiter(rate.Every(time.Second/5), 10))
	return limiter.(*rate.Limiter)
}

// addConn проверяет все лимиты и добавляет соединение. Возвращает false, если нужно отклонить.
func addConn(c net.Conn, ip string) bool {
	// 1. Проверяем общий лимит подключений
	if totalConnections.Load() >= MAX_CONNECTIONS {
		log.Printf("⚠️ Достигнут общий лимит подключений (%d). Отклоняем %s", MAX_CONNECTIONS, ip)
		c.Close()
		return false
	}

	// 2. Проверяем Rate Limit (DDoS защита по частоте запросов)
	limiter := getIPLimiter(ip)
	if !limiter.Allow() {
		log.Printf("⚠️ Rate limit превышен для IP %s. Соединение разорвано.", ip)
		c.Close()
		return false
	}

	// 3. Проверяем лимит одновременных соединений с одного IP
	connCount, _ := ipConnections.LoadOrStore(ip, &atomic.Int32{})
	count := connCount.(*atomic.Int32)
	if count.Load() >= MAX_CONNECTIONS_PER_IP {
		log.Printf("⚠️ Превышен лимит подключений для IP %s (%d). Соединение разорвано.", ip, MAX_CONNECTIONS_PER_IP)
		c.Close()
		return false
	}

	// Увеличиваем счетчик подключений этого IP
	count.Add(1)

	// 4. Добавляем в глобальный менеджер подключений
	connManager.Lock()
	connManager.connections[c] = ip
	connManager.Unlock()

	totalConnections.Add(1)
	return true
}

func removeConn(c net.Conn) {
	connManager.Lock()
	ip, exists := connManager.connections[c]
	delete(connManager.connections, c)
	connManager.Unlock()

	if exists {
		totalConnections.Add(-1)
		if count, ok := ipConnections.Load(ip); ok {
			count.(*atomic.Int32).Add(-1)
		}
	}
}

func closeAllConns() {
	connManager.Lock()
	defer connManager.Unlock()
	for c := range connManager.connections {
		c.Close() // Принудительно разрываем все активные туннели
	}
	connManager.connections = make(map[net.Conn]string)
}

func getActiveClientsCount() int {
	return int(totalConnections.Load()) // Чтение без мьютекса, так как это atomic
}

func startListening(settings Settings, blackList, whiteList map[string]bool) {
	var err error
	listener, err = net.Listen("tcp", ":"+settings.Port)
	if err != nil {
		log.Printf("❌ Ошибка запуска слушателя на порту %s: %v", settings.Port, err)
		isRunning.Store(false)
		return
	}
	log.Printf("✅ Слушатель запущен на порту %s", settings.Port)

	for isRunning.Load() {
		conn, err := listener.Accept()
		if err != nil {
			// Если ошибка вызвана тем, что мы сами закрыли listener (команда S или Q)
			if !isRunning.Load() {
				break
			}
			continue
		}

		clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

		// ✅ Вызываем addConn ТОЛЬКО ОДИН РАЗ. Если false, соединение уже закрыто внутри addConn
		if !addConn(conn, clientIP) {
			continue
		}

		go func(c net.Conn, ip string) {
			defer removeConn(c)
			handleConnection(c, settings, blackList, whiteList)
		}(conn, clientIP)
	}

	// При выходе из цикла гарантированно закрываем listener и все соединения
	if listener != nil {
		listener.Close()
	}
	closeAllConns()
	log.Println("⏸ Слушатель остановлен, все соединения разорваны.")
}

func drawUI() {
	spinners := []string{"\\", "|", "/", "-"}
	i := 0
	for {
		time.Sleep(250 * time.Millisecond)

		status := "🔴 ОСТАНОВЛЕН"
		if isRunning.Load() {
			status = "🟢 РАБОТАЕТ"
		}

		logFile := "нет"
		if pLogger != nil {
			logFile = pLogger.GetCurrentFile()
		}

		fmt.Printf("\r%s %-14s | Клиентов: %-3d | Лог: %s | [L] Список [S] Стоп [R] Старт [Esc/Q] Выход",
			spinners[i%4], status, getActiveClientsCount(), logFile)
		i++
	}
}

func printClients() {
	fmt.Print("\r\033[2K")
	fmt.Println("\n\n=== 📋 Активные клиенты ===")
	connManager.RLock() // Используем RLock для чтения
	if len(connManager.connections) == 0 {
		fmt.Println("  (Нет активных подключений)")
	} else {
		for _, ip := range connManager.connections {
			fmt.Printf("  ▶ %-18s (соединение активно)\n", ip)
		}
	}
	connManager.RUnlock()
	fmt.Println("===========================\n")
}

func main() {
	InitLogger()

	settings := loadSettings("settings.ini")
	blackList := loadDomainList("blacklist.txt")
	whiteList := loadDomainList("whitelist.txt")

	go drawUI()
	go handleKeyboard(settings, blackList, whiteList)

	isRunning.Store(true)

	// Главный цикл приложения: перезапускает слушатель, если isRunning становится true после паузы
	for {
		if isQuitting.Load() {
			break
		}
		if isRunning.Load() {
			startListening(settings, blackList, whiteList)
		}
		time.Sleep(100 * time.Millisecond) // Чтобы не грузить CPU в паузе
	}

	pLogger.Close()
	keyboard.Close()
	fmt.Println("\n\n✅ Прокси-сервер корректно остановлен. До встречи!")
}

func handleKeyboard(settings Settings, blackList, whiteList map[string]bool) {
	err := keyboard.Open()
	if err != nil {
		panic(err)
	}
	defer keyboard.Close()

	for {
		char, key, err := keyboard.GetKey()
		if err != nil {
			break
		}

		// 1. Глобальный выход (работает всегда)
		if key == keyboard.KeyEsc || char == 'q' || char == 'Q' || char == 'й' || char == 'Й' {
			fmt.Print("\r\033[2K")
			fmt.Println("\n\n⏹ Получена команда выхода. Завершение работы...")
			isQuitting.Store(true)
			if listener != nil {
				listener.Close()
			}
			break
		}

		// 2. Список клиентов
		if char == 'l' || char == 'L' || char == 'д' || char == 'Д' {
			printClients()
		}

		// 3. Стоп (S) -> Переход во вложенный цикл ожидания R или Q
		if char == 's' || char == 'S' || char == 'ы' || char == 'Ы' {
			if isRunning.Load() {
				fmt.Print("\r\033[2K")
				fmt.Println("\n\n⏸ Получена команда S. Остановка слушателя и разрыв соединений...")
				isRunning.Store(false)
				if listener != nil {
					listener.Close() // Мгновенно прерывает listener.Accept()
				}

				// === ВЛОЖЕННЫЙ ЦИКЛ ОЖИДАНИЯ ===
				fmt.Println("🔄 Режим паузы. Нажмите [R] для продолжения или [Q/Esc] для выхода.")
				for {
					pChar, pKey, pErr := keyboard.GetKey()
					if pErr != nil {
						break
					}

					// Выход из паузы и полное завершение программы
					if pKey == keyboard.KeyEsc || pChar == 'q' || pChar == 'Q' || pChar == 'й' || pChar == 'Й' {
						fmt.Print("\r\033[2K")
						fmt.Println("\n\n⏹ Получена команда выхода. Завершение работы...")
						isQuitting.Store(true)
						break // Выход из вложенного цикла
					}

					// Возобновление работы
					if pChar == 'r' || pChar == 'R' || pChar == 'к' || pChar == 'К' {
						fmt.Print("\r\033[2K")
						fmt.Println("\n\n▶ Получена команда R. Запуск прослушивания порта...")
						isRunning.Store(true)
						break // Выход из вложенного цикла, вернемся в основной цикл клавиатуры
					}

					// Разрешаем смотреть список клиентов даже в режиме паузы
					if pChar == 'l' || pChar == 'L' || pChar == 'д' || pChar == 'Д' {
						printClients()
					}
				}

				// Если после вложенного цикла флаг isQuitting установлен, прерываем и основной цикл
				if isQuitting.Load() {
					break
				}
			}
		}
	}
}
