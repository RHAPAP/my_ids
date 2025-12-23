from flask import Flask, jsonify
import sqlite3
import time

app = Flask(__name__)
DB_NAME = "packets.db"

@app.route('/metrics', methods=['GET'])
def get_metrics():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute('''
        SELECT start_time, total_packets, tcp_packets, udp_packets, icmp_packets, unique_sources, is_attack
        FROM statistics
        ORDER BY id DESC
        LIMIT 10
    ''')
    rows = cursor.fetchall()
    conn.close()

    if not rows:
        return jsonify({"error": "No data"}), 404

    metrics = []
    for row in rows:
        metrics.append({
            "time": row[0],
            "total_packets": row[1],
            "tcp_packets": row[2],
            "udp_packets": row[3],
            "icmp_packets": row[4],
            "unique_sources": row[5],
            "is_attack": row[6]
        })

    return jsonify(metrics), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
