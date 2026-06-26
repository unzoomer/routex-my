package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type RegisterRequest struct {
	PublicKey string `json:"public_key"`
}

type RegisterResponse struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	ClientIP string `json:"client_ip"`
}

var (
	mu          sync.Mutex
	validKeyReg = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
)

type Server struct {
	port string
}

func New(port string) *Server {
	return &Server{port: port}
}

func (s *Server) Start() error {
	http.HandleFunc("/api/register", handleRegister)
	http.HandleFunc("/api/health", handleHealth)
	log.Printf("[api] Listening on :%s", s.port)
	return http.ListenAndServe(":"+s.port, nil)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// peerIPs читает реальное состояние wg0 и возвращает карту:
// публичный ключ -> назначенный IP (без /32). Это источник правды
// вместо счётчика в памяти, который сбрасывался при рестарте.
func peerIPs() (map[string]string, error) {
	out, err := exec.Command("wg", "show", "wg0", "allowed-ips").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("wg show: %v (%s)", err, out)
	}
	result := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0]
		for _, cidr := range fields[1:] {
			ip := strings.Split(cidr, "/")[0]
			if strings.HasPrefix(ip, "10.0.0.") {
				result[key] = ip
				break
			}
		}
	}
	return result, nil
}

// nextFreeIP подбирает наименьший свободный адрес 10.0.0.X (2..254),
// .1 занят самим сервером. Заполняет дырки в пуле.
func nextFreeIP(peers map[string]string) (string, error) {
	used := map[int]bool{1: true}
	for _, ip := range peers {
		parts := strings.Split(ip, ".")
		if len(parts) == 4 {
			if n, err := strconv.Atoi(parts[3]); err == nil {
				used[n] = true
			}
		}
	}
	for i := 2; i <= 254; i++ {
		if !used[i] {
			return fmt.Sprintf("10.0.0.%d", i), nil
		}
	}
	return "", fmt.Errorf("address pool exhausted")
}

func handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	if !validKeyReg.MatchString(req.PublicKey) {
		writeJSON(w, http.StatusBadRequest, RegisterResponse{
			Success: false,
			Message: "invalid public key format",
		})
		return
	}

	mu.Lock()
	defer mu.Unlock()

	peers, err := peerIPs()
	if err != nil {
		log.Printf("[api] peerIPs error: %v", err)
		writeJSON(w, http.StatusInternalServerError, RegisterResponse{
			Success: false,
			Message: "failed to read wg state",
		})
		return
	}

	// Повторная регистрация того же ключа — возвращаем уже выданный IP,
	// не плодим дубли пиров.
	if ip, ok := peers[req.PublicKey]; ok {
		log.Printf("[api] peer %s... already registered with %s", req.PublicKey[:8], ip)
		writeJSON(w, http.StatusOK, RegisterResponse{
			Success:  true,
			Message:  "already registered",
			ClientIP: ip,
		})
		return
	}

	clientIP, err := nextFreeIP(peers)
	if err != nil {
		log.Printf("[api] %v", err)
		writeJSON(w, http.StatusInternalServerError, RegisterResponse{
			Success: false,
			Message: "address pool exhausted",
		})
		return
	}

	cmd := exec.Command("wg", "set", "wg0",
		"peer", req.PublicKey,
		"allowed-ips", clientIP+"/32",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("[api] wg set error: %v, output: %s", err, out)
		writeJSON(w, http.StatusInternalServerError, RegisterResponse{
			Success: false,
			Message: "failed to register key",
		})
		return
	}

	// Фиксируем пира в /etc/wireguard/wg0.conf, чтобы пережил рестарт.
	if out, err := exec.Command("wg-quick", "save", "wg0").CombinedOutput(); err != nil {
		log.Printf("[api] wg-quick save error: %v, output: %s", err, out)
	}

	log.Printf("[api] Registered peer %s... with IP %s", req.PublicKey[:8], clientIP)

	writeJSON(w, http.StatusOK, RegisterResponse{
		Success:  true,
		Message:  "registered successfully",
		ClientIP: clientIP,
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
