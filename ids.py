import sqlite3
import time
from datetime import datetime, timedelta
from scapy.all import sniff, IP, TCP, UDP, ICMP
import threading
import statistics

DB_NAME = "packets.db"
INTERVAL_SEC = 10
NORMAL_THRESHOLD_MULTIPLIER = 2.0
MIN_ATTACK_SOURCES = 5
MIN_PACKETS_PER_SOURCE = 10

packet_buffer = []
lock = threading.Lock()

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS packets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            packet_size INTEGER,
            is_syn_flood BOOLEAN DEFAULT 0,
            is_icmp_flood BOOLEAN DEFAULT 0
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS statistics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            start_time DATETIME,
            end_time DATETIME,
            total_packets INTEGER,
            tcp_packets INTEGER,
            udp_packets INTEGER,
            icmp_packets INTEGER,
            avg_packet_size REAL,
            unique_sources INTEGER,
            attack_type TEXT,
            is_attack BOOLEAN DEFAULT 0,
            src_ips TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_packet_to_db(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol = "UNKNOWN"
        src_port = None
        dst_port = None
        is_syn_flood = 0
        is_icmp_flood = 0

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            if packet[TCP].flags == 'S':
                is_syn_flood = 1
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"
            if hasattr(packet[ICMP], 'type') and packet[ICMP].type == 8:
                is_icmp_flood = 0
            else:
                is_icmp_flood = 1

        packet_size = len(packet)

        with lock:
            packet_buffer.append({
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol,
                'src_port': src_port,
                'dst_port': dst_port,
                'packet_size': packet_size,
                'is_syn_flood': is_syn_flood,
                'is_icmp_flood': is_icmp_flood
            })

def analyze_and_save_statistics():
    while True:
        time.sleep(INTERVAL_SEC)
        current_time = datetime.now()
        start_time = current_time - timedelta(seconds=INTERVAL_SEC)

        with lock:
            if not packet_buffer:
                continue

            total = len(packet_buffer)
            tcp_count = sum(1 for p in packet_buffer if p['protocol'] == 'TCP')
            udp_count = sum(1 for p in packet_buffer if p['protocol'] == 'UDP')
            icmp_count = sum(1 for p in packet_buffer if p['protocol'] == 'ICMP')
            avg_size = sum(p['packet_size'] for p in packet_buffer) / total if total > 0 else 0
            unique_sources = len(set(p['src_ip'] for p in packet_buffer))
            unique_ips = list(set(p['src_ip'] for p in packet_buffer))

            is_attack = False
            attack_type = ""

            syn_flood_count = sum(1 for p in packet_buffer if p['is_syn_flood'] == 1)
            if syn_flood_count > total * 0.7:
                is_attack = True
                attack_type = "DDoS"

            udp_by_port = {}
            for p in packet_buffer:
                if p['protocol'] == 'UDP':
                    port = p['dst_port']
                    udp_by_port[port] = udp_by_port.get(port, 0) + 1
            if udp_by_port:
                max_udp_port_count = max(udp_by_port.values())
                if max_udp_port_count > total * 0.6:
                    is_attack = True
                    attack_type = "DDoS"

            if unique_sources >= MIN_ATTACK_SOURCES:
                source_counts = {}
                for p in packet_buffer:
                    source_counts[p['src_ip']] = source_counts.get(p['src_ip'], 0) + 1
                aggressive_sources = sum(1 for count in source_counts.values() if count >= MIN_PACKETS_PER_SOURCE)
                if aggressive_sources >= MIN_ATTACK_SOURCES:
                    is_attack = True
                    attack_type = "DDoS"

            icmp_flood_count = sum(1 for p in packet_buffer if p['is_icmp_flood'] == 1)
            if icmp_flood_count > total * 0.8:
                is_attack = True
                attack_type = "DDoS"

            normal_threshold = get_normal_threshold()

            if total > normal_threshold * NORMAL_THRESHOLD_MULTIPLIER and is_attack:
                is_attack = True
            else:
                is_attack = False
                attack_type = ""

            conn = sqlite3.connect(DB_NAME)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO statistics (start_time, end_time, total_packets, tcp_packets, udp_packets, icmp_packets, avg_packet_size, unique_sources, attack_type, is_attack, src_ips)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (start_time, current_time, total, tcp_count, udp_count, icmp_count, avg_size, unique_sources, attack_type, int(is_attack), ','.join(unique_ips)))
            conn.commit()
            conn.close()

            if is_attack:
                print(f"[{current_time}] ATTACK DETECTED! Type: {attack_type}. Packets: {total} (Sources: {unique_sources})")
            else:
                print(f"[{current_time}] Normal activity. Packets: {total} (Sources: {unique_sources})")

            packet_buffer.clear()

def get_normal_threshold():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT total_packets FROM statistics ORDER BY id DESC LIMIT 10")
    rows = cursor.fetchall()
    conn.close()

    if not rows:
        return 10

    return statistics.mean(row[0] for row in rows)

def packet_callback(packet):
    save_packet_to_db(packet)

def main():
    print(" Запуск IDS... Для остановк нажмите Ctrl+C")
    init_db()

    analysis_thread = threading.Thread(target=analyze_and_save_statistics, daemon=True)
    analysis_thread.start()

    try:
        sniff(prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\n IDS остановлен.")

if __name__ == "__main__":
    from datetime import timedelta
    main()
