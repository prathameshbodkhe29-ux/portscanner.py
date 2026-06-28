import socket
import threading
import queue
import logging
from datetime import datetime

# ==========================
# Configuration
# ==========================

MAX_THREADS = 100
DEFAULT_TIMEOUT = 1.0

# ==========================
# Logging Setup
# ==========================

logging.basicConfig(
    filename="portscan.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# ==========================
# Shared Resources
# ==========================

port_queue = queue.Queue()
print_lock = threading.Lock()

# ==========================
# Port Scan Function
# ==========================

def scan_port(host, port, timeout):
    try:
        # Detect IPv4 or IPv6 automatically
        addr_info = socket.getaddrinfo(
            host,
            port,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        family, socktype, proto, canonname, sockaddr = addr_info[0]

        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)

        result = sock.connect_ex(sockaddr)

        if result == 0:
            status = "OPEN"
        else:
            status = "CLOSED"

        sock.close()

    except socket.timeout:
        status = "TIMEOUT"

    except Exception as e:
        status = f"ERROR ({e})"

    with print_lock:
        print(f"Port {port:<6} : {status}")

    logging.info(f"{host}:{port} -> {status}")

# ==========================
# Worker Thread
# ==========================

def worker(host, timeout):
    while not port_queue.empty():
        try:
            port = port_queue.get_nowait()
            scan_port(host, port, timeout)
            port_queue.task_done()
        except queue.Empty:
            break

# ==========================
# Scanner Function
# ==========================

def start_scan(host, start_port, end_port, timeout):

    for port in range(start_port, end_port + 1):
        port_queue.put(port)

    threads = []

    for _ in range(min(MAX_THREADS, end_port - start_port + 1)):
        t = threading.Thread(
            target=worker,
            args=(host, timeout),
            daemon=True
        )
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

# ==========================
# Main Program
# ==========================

def main():

    print("=" * 50)
    print("Python IPv4 / IPv6 TCP Port Scanner")
    print("=" * 50)

    host = input("Enter Host/IP (IPv4 or IPv6): ").strip()

    try:
        start_port = int(input("Start Port: "))
        end_port = int(input("End Port: "))

        if start_port < 1 or end_port > 65535:
            raise ValueError

    except ValueError:
        print("Invalid port range.")
        return

    timeout_input = input(
        f"Timeout in seconds [{DEFAULT_TIMEOUT}]: "
    ).strip()

    timeout = DEFAULT_TIMEOUT

    if timeout_input:
        try:
            timeout = float(timeout_input)
        except ValueError:
            pass

    print("\nResolving host...")

    try:
        resolved = socket.getaddrinfo(
            host,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        ip_version = "IPv6" if resolved[0][0] == socket.AF_INET6 else "IPv4"

        print(f"Target : {host}")
        print(f"Detected: {ip_version}")
        print(f"Ports   : {start_port}-{end_port}")
        print(f"Started : {datetime.now()}")
        print("-" * 50)

    except Exception as e:
        print(f"Host resolution failed: {e}")
        return

    start_scan(host, start_port, end_port, timeout)

    print("-" * 50)
    print("Scan Complete.")
    print("Results logged to portscan.log")

if __name__ == "__main__":
    main()