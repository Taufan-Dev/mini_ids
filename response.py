"""
Mini IDS - Intrusion Response Handler
Modul untuk menangani respon terhadap intrusi yang terdeteksi
"""

import json
from datetime import datetime
from enum import Enum

class ResponseAction(Enum):
    """Tipe aksi respon"""
    LOG = "LOG"
    ALERT = "ALERT"
    BLOCK = "BLOCK"
    QUARANTINE = "QUARANTINE"

class IntrusionResponse:
    """
    Handler untuk merespon intrusi yang terdeteksi
    """
    
    def __init__(self, log_file="intrusion_logs.txt"):
        self.log_file = log_file
        self.blocked_ips = set()
        self.alerts = []
        
    def respond(self, scan_result):
        """
        Merespon hasil scanning
        
        Args:
            scan_result: hasil dari scanner
        
        Returns:
            dict dengan aksi yang diambil
        """
        actions_taken = []
        
        if scan_result['is_malicious']:
            # 1. LOG - selalu log intrusi
            self._log_intrusion(scan_result)
            actions_taken.append(ResponseAction.LOG)
            
            # 2. ALERT - buat alert
            alert = self._create_alert(scan_result)
            self.alerts.append(alert)
            actions_taken.append(ResponseAction.ALERT)
            
            # 3. BLOCK - block IP jika serangan kritis
            if self._is_critical_attack(scan_result):
                self._block_ip(scan_result['source_ip'])
                actions_taken.append(ResponseAction.BLOCK)
            
            # 4. QUARANTINE - karantina payload
            self._quarantine_payload(scan_result)
            actions_taken.append(ResponseAction.QUARANTINE)
        
        return {
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'actions_taken': [action.value for action in actions_taken],
            'details': scan_result
        }
    
    def _log_intrusion(self, scan_result):
        """Log intrusi ke file"""
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                log_entry = {
                    'timestamp': scan_result['timestamp'],
                    'source_ip': scan_result['source_ip'],
                    'dest_port': scan_result['dest_port'],
                    'attacks': [
                        {
                            'type': attack['type'],
                            'matched_text': attack['matched_text']
                        } 
                        for attack in scan_result['attacks_detected']
                    ]
                }
                f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')
        except Exception as e:
            print(f"Error logging intrusion: {e}")
    
    def _create_alert(self, scan_result):
        """Buat alert untuk intrusi"""
        severity = self._calculate_severity(scan_result)
        
        alert = {
            'timestamp': scan_result['timestamp'],
            'severity': severity,
            'source_ip': scan_result['source_ip'],
            'attack_types': list(set(attack['type'] for attack in scan_result['attacks_detected'])),
            'attack_count': len(scan_result['attacks_detected']),
            'message': self._generate_alert_message(scan_result, severity)
        }
        
        return alert
    
    def _calculate_severity(self, scan_result):
        """Hitung tingkat keparahan serangan"""
        attack_count = len(scan_result['attacks_detected'])
        attack_types = set(attack['type'] for attack in scan_result['attacks_detected'])
        
        # Serangan kritis
        critical_attacks = {'SQL_INJECTION', 'COMMAND_INJECTION', 'XXE_INJECTION'}
        
        if attack_types & critical_attacks:
            return 'CRITICAL'
        elif attack_count > 2:
            return 'HIGH'
        elif attack_count > 1:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _generate_alert_message(self, scan_result, severity):
        """Generate pesan alert"""
        attack_types = ', '.join(set(attack['type'] for attack in scan_result['attacks_detected']))
        
        return (f"[{severity}] Intrusi terdeteksi dari {scan_result['source_ip']} - "
                f"Tipe serangan: {attack_types}")
    
    def _is_critical_attack(self, scan_result):
        """Check apakah serangan termasuk kritis"""
        critical_attacks = {'SQL_INJECTION', 'COMMAND_INJECTION', 'XXE_INJECTION'}
        attack_types = set(attack['type'] for attack in scan_result['attacks_detected'])
        
        return bool(attack_types & critical_attacks)
    
    def _block_ip(self, ip_address):
        """Block IP address"""
        self.blocked_ips.add(ip_address)
        print(f"🚫 IP {ip_address} telah diblokir!")
    
    def _quarantine_payload(self, scan_result):
        """Karantina payload berbahaya"""
        # Simulasi karantina - dalam implementasi nyata bisa disimpan ke database
        quarantine_file = "quarantine.txt"
        try:
            with open(quarantine_file, 'a', encoding='utf-8') as f:
                entry = {
                    'timestamp': scan_result['timestamp'],
                    'payload': scan_result['payload'],
                    'attacks': [attack['type'] for attack in scan_result['attacks_detected']]
                }
                f.write(json.dumps(entry, ensure_ascii=False) + '\n')
        except Exception as e:
            print(f"Error quarantining payload: {e}")
    
    def is_ip_blocked(self, ip_address):
        """Check apakah IP sudah diblokir"""
        return ip_address in self.blocked_ips
    
    def get_alerts(self, severity=None):
        """Dapatkan alerts, opsional filter berdasarkan severity"""
        if severity:
            return [alert for alert in self.alerts if alert['severity'] == severity]
        return self.alerts
    
    def get_blocked_ips(self):
        """Dapatkan list IP yang diblokir"""
        return list(self.blocked_ips)
    
    def unblock_ip(self, ip_address):
        """Unblock IP address"""
        if ip_address in self.blocked_ips:
            self.blocked_ips.remove(ip_address)
            return True
        return False
    
    def print_alert(self, alert):
        """Print alert dengan format yang bagus"""
        severity_colors = {
            'CRITICAL': '\033[91m',  # Red
            'HIGH': '\033[93m',      # Yellow
            'MEDIUM': '\033[94m',    # Blue
            'LOW': '\033[92m'        # Green
        }
        reset_color = '\033[0m'
        
        color = severity_colors.get(alert['severity'], '')
        
        print(f"\n{'='*70}")
        print(f"{color}🚨 ALERT - {alert['severity']}{reset_color}")
        print(f"{'='*70}")
        print(f"Waktu: {alert['timestamp']}")
        print(f"Sumber: {alert['source_ip']}")
        print(f"Tipe Serangan: {', '.join(alert['attack_types'])}")
        print(f"Jumlah Serangan: {alert['attack_count']}")
        print(f"Pesan: {alert['message']}")
        print(f"{'='*70}\n")