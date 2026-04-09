import sqlite3
import os
import json
import time
from datetime import datetime

class Database:
    def __init__(self, db_path="iamdns.db"):
        self.db_path = db_path
        self._init_db()

    def _get_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_conn() as conn:
            # Hosts table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS hosts (
                    mac TEXT PRIMARY KEY,
                    ip TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    os_family TEXT,
                    os_gen TEXT,
                    last_seen REAL,
                    first_seen REAL,
                    is_gateway INTEGER DEFAULT 0,
                    risk_level TEXT DEFAULT 'low',
                    notes TEXT
                )
            """)
            # Scan history
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL,
                    mode TEXT,
                    iface TEXT,
                    targets_found INTEGER
                )
            """)
            # Services table (ports discovered)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS services (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac TEXT,
                    port INTEGER,
                    protocol TEXT,
                    service TEXT,
                    version TEXT,
                    last_seen REAL,
                    FOREIGN KEY (mac) REFERENCES hosts (mac)
                )
            """)
            conn.commit()

    def upsert_host(self, mac, ip=None, hostname=None, vendor=None, os_f=None, os_g=None, is_gw=0):
        now = time.time()
        with self._get_conn() as conn:
            # Check if exists
            cur = conn.execute("SELECT first_seen FROM hosts WHERE mac = ?", (mac,))
            row = cur.fetchone()
            if row:
                # Update
                conn.execute("""
                    UPDATE hosts SET 
                    ip = COALESCE(?, ip), 
                    hostname = COALESCE(?, hostname),
                    vendor = COALESCE(?, vendor),
                    os_family = COALESCE(?, os_family),
                    os_gen = COALESCE(?, os_gen),
                    last_seen = ?,
                    is_gateway = ?
                    WHERE mac = ?
                """, (ip, hostname, vendor, os_f, os_g, now, is_gw, mac))
            else:
                # Insert
                conn.execute("""
                    INSERT INTO hosts (mac, ip, hostname, vendor, os_family, os_gen, last_seen, first_seen, is_gateway)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (mac, ip, hostname, vendor, os_f, os_g, now, now, is_gw))
            conn.commit()

    def add_service(self, mac, port, protocol='TCP', service=None, version=None):
        now = time.time()
        with self._get_conn() as conn:
            conn.execute("""
                INSERT INTO services (mac, port, protocol, service, version, last_seen)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (mac, port, protocol, service, version, now))
            conn.commit()

    def get_all_hosts(self):
        with self._get_conn() as conn:
            cur = conn.execute("SELECT * FROM hosts ORDER BY last_seen DESC")
            hosts = [dict(row) for row in cur.fetchall()]
            for h in hosts:
                cur_s = conn.execute("SELECT * FROM services WHERE mac = ?", (h['mac'],))
                h['services'] = [dict(s) for s in cur_s.fetchall()]
            return hosts

    def get_topology(self):
        # returns nodes and edges for vis.js
        hosts = self.get_all_hosts()
        nodes = []
        edges = []
        gateway = None

        for h in hosts:
            if h['is_gateway']:
                gateway = h['mac']
            nodes.append({
                'id': h['mac'],
                'label': h['ip'] or h['mac'],
                'title': f"Host: {h['ip']}<br>MAC: {h['mac']}<br>OS: {h['os_family'] or 'Unknown'}",
                'group': 'gateway' if h['is_gateway'] else 'host'
            })

        if gateway:
            for h in hosts:
                if h['mac'] != gateway:
                    edges.append({'from': h['mac'], 'to': gateway})
        
        return {'nodes': nodes, 'edges': edges}

    def log_scan(self, mode, iface, count):
        with self._get_conn() as conn:
            conn.execute("INSERT INTO scans (timestamp, mode, iface, targets_found) VALUES (?, ?, ?, ?)",
                         (time.time(), mode, iface, count))
            conn.commit()
