"""
Mini IDS - Payload Scanner
Modul untuk memindai dan menganalisis payload
"""

from datetime import datetime
from dfa_engine import DFAEngine

class PayloadScanner:
    """
    Scanner untuk menganalisis payload yang masuk
    """
    
    def __init__(self, dfa_engine):
        self.dfa_engine = dfa_engine
        self.scan_history = []
        
    def scan(self, payload, source_ip="unknown", dest_port="unknown"):
        """
        Scan payload dan catat hasilnya
        
        Args:
            payload: string payload yang akan di-scan
            source_ip: IP sumber (opsional)
            dest_port: port tujuan (opsional)
        
        Returns:
            dict hasil scanning
        """
        timestamp = datetime.now()
        
        # Lakukan scanning menggunakan DFA
        result = self.dfa_engine.detailed_scan(payload)
        
        # Tambahkan metadata
        result['timestamp'] = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        result['source_ip'] = source_ip
        result['dest_port'] = dest_port
        
        # Simpan ke history
        self.scan_history.append(result)
        
        return result
    
    def get_statistics(self):
        """
        Dapatkan statistik scanning
        """
        total_scans = len(self.scan_history)
        malicious_scans = sum(1 for scan in self.scan_history if scan['is_malicious'])
        clean_scans = total_scans - malicious_scans
        
        # Hitung tipe serangan
        attack_types = {}
        for scan in self.scan_history:
            for attack in scan['attacks_detected']:
                attack_type = attack['type']
                attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
        
        return {
            'total_scans': total_scans,
            'malicious_scans': malicious_scans,
            'clean_scans': clean_scans,
            'detection_rate': (malicious_scans / total_scans * 100) if total_scans > 0 else 0,
            'attack_types_detected': attack_types
        }
    
    def get_history(self, limit=None):
        """
        Dapatkan history scanning
        
        Args:
            limit: batasi jumlah history yang dikembalikan
        """
        if limit:
            return self.scan_history[-limit:]
        return self.scan_history
    
    def clear_history(self):
        """Clear scan history"""
        self.scan_history = []