# ripe_importer_pro.py
import sqlite3
import ipaddress
import gzip
import argparse
from typing import Dict, List

class RIPEImporter:
    def __init__(self, db_path='ripe.db'):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """Initialise la structure de la base"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS ripe_networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inetnum TEXT NOT NULL,
                netname TEXT,
                descr TEXT,
                country TEXT,
                admin_c TEXT,
                tech_c TEXT,
                status TEXT,
                mnt_by TEXT,
                created TEXT,
                last_modified TEXT,
                source TEXT,
                first_ip INTEGER,
                last_ip INTEGER
            )""")
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_ripe_range 
            ON ripe_networks (first_ip, last_ip)
            """)
    
    def import_from_file(self, ripe_file: str, batch_size=10000):
        """Importe les données avec transactions batch"""
        open_func = gzip.open if ripe_file.endswith('.gz') else open
        mode = 'rt' if ripe_file.endswith('.gz') else 'r'
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("PRAGMA journal_mode = MEMORY")
            conn.execute("PRAGMA synchronous = OFF")
            
            with open_func(ripe_file, mode, encoding='latin-1') as f:
                current_entry = []
                count = 0
                
                for line in f:
                    line = line.strip()
                    if line.startswith('inetnum:'):
                        if current_entry:
                            self._insert_entry(conn, current_entry)
                            count += 1
                            if count % batch_size == 0:
                                conn.commit()
                                print(f"Importés: {count} entrées")
                        current_entry = [line]
                    elif line and not line.startswith('#'):
                        current_entry.append(line)
                
                if current_entry:  # Dernière entrée
                    self._insert_entry(conn, current_entry)
            
            conn.commit()
        print(f"Import terminé. Total: {count + 1} entrées")
    
    def _insert_entry(self, conn, entry_lines):
        """Insère une entrée dans la base"""
        entry = self._parse_entry(entry_lines)
        if 'first_ip' not in entry:
            return
            
        conn.execute("""
        INSERT INTO ripe_networks VALUES (
            NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )""", (
            entry.get('inetnum'),
            entry.get('netname'),
            '\n'.join(entry.get('descr', [])),
            entry.get('country'),
            entry.get('admin-c'),
            entry.get('tech-c'),
            entry.get('status'),
            entry.get('mnt-by'),
            entry.get('created'),
            entry.get('last-modified'),
            entry.get('source'),
            entry.get('first_ip'),
            entry.get('last_ip')
        ))
    
    def _parse_entry(self, lines: List[str]) -> Dict:
        """Version optimisée avec split direct pour les plages"""
        entry = {}
        for line in lines:
            if ':' not in line:
                continue
            key, value = (s.strip() for s in line.split(':', 1))
            
            if key == 'descr':
                entry.setdefault(key, []).append(value)
            else:
                entry[key] = value
        
        # Traitement spécial pour inetnum
        if 'inetnum' in entry:
            try:
                ip_range = entry['inetnum']
                if ' - ' in ip_range:  # Format "X.X.X.X - Y.Y.Y.Y"
                    start, end = map(str.strip, ip_range.split(' - ', 1))
                    entry['first_ip'] = int(ipaddress.ip_address(start))
                    entry['last_ip'] = int(ipaddress.ip_address(end))
                elif '/' in ip_range:  # Format CIDR
                    net = ipaddress.ip_network(ip_range, strict=False)
                    entry['first_ip'] = int(net.network_address)
                    entry['last_ip'] = int(net.broadcast_address)
                else:  # Adresse unique
                    ip = int(ipaddress.ip_address(ip_range))
                    entry['first_ip'] = entry['last_ip'] = ip
            except ValueError:
                entry['error'] = "Invalid IP format"
        
        return entry

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Import optimisé de la base RIPE")
    parser.add_argument('ripe_file', help="Chemin vers ripe.db.inetnum[.gz]")
    parser.add_argument('--db', default='ripe.db', help="Fichier de sortie SQLite")
    args = parser.parse_args()
    
    importer = RIPEImporter(args.db)
    importer.import_from_file(args.ripe_file)
