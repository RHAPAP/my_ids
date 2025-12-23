from flask import Flask, render_template
import sqlite3

app = Flask(__name__)
DB_NAME = "packets.db"

@app.route('/')
def index():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute('''
        SELECT start_time, end_time, total_packets, tcp_packets, udp_packets, icmp_packets,
               avg_packet_size, unique_sources, attack_type, is_attack, src_ips
        FROM statistics
        ORDER BY id DESC
        LIMIT 20
    ''')
    rows = cursor.fetchall()
    conn.close()

    data = []
    for row in rows:
        start_time, end_time, total_packets, tcp_packets, udp_packets, icmp_packets, \
        avg_packet_size, unique_sources, attack_type, is_attack, src_ips = row

        if is_attack:
            attack_type_display = "DDoS"
        else:
            attack_type_display = attack_type or "—"

        ip_list = src_ips.split(',') if src_ips else []

        data.append({
            'start_time': start_time,
            'end_time': end_time,
            'total_packets': total_packets,
            'tcp_packets': tcp_packets,
            'udp_packets': udp_packets,
            'icmp_packets': icmp_packets,
            'avg_packet_size': round(avg_packet_size, 2) if avg_packet_size else 0,
            'unique_sources': unique_sources,
            'attack_type': attack_type_display,
            'is_attack': is_attack,
            'src_ips': ', '.join(ip_list) if ip_list else "—"
        })

    return render_template('dashboard.html', data=data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
