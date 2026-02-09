"""
Mini IDS - Main Program
Simulasi Intrusion Detection System berbasis DFA
"""

import sys
from signatures import AttackSignatures
from dfa_engine import DFAEngine
from scanner import PayloadScanner
from response import IntrusionResponse

class MiniIDS:
    """
    Main class untuk Mini IDS
    """
    
    def __init__(self):
        print("🛡️  Menginisialisasi Mini IDS...")
        
        # Initialize components
        self.signatures = AttackSignatures()
        self.dfa_engine = DFAEngine(self.signatures.get_all_signatures())
        self.scanner = PayloadScanner(self.dfa_engine)
        self.response_handler = IntrusionResponse()
        
        print("✅ Mini IDS berhasil diinisialisasi!\n")
    
    def display_banner(self):
        """Tampilkan banner aplikasi"""
        banner = """
╔════════════════════════════════════════════════════════════════╗
║                                                                ║
║       🛡️  MINI IDS - Intrusion Detection System 🛡️            ║
║                    Berbasis DFA (Python)                       ║
║                                                                ║
║  Fitur:                                                        ║
║  ✓ Deteksi SQL Injection                                       ║
║  ✓ Deteksi XSS (Cross-Site Scripting)                          ║
║  ✓ Deteksi Path Traversal                                    ║
║  ✓ Deteksi Command Injection                                 ║
║  ✓ Deteksi LDAP Injection                                    ║
║  ✓ Deteksi XXE Injection                                     ║
║  ✓ Respon Otomatis (Log, Alert, Block, Quarantine)          ║
║                                                                ║
╚════════════════════════════════════════════════════════════════╝
        """
        print(banner)
    
    def scan_payload(self, payload, source_ip="192.168.1.100", dest_port="80"):
        """
        Scan single payload
        """
        print(f"\n{'─'*70}")
        print(f"🔍 Memindai payload dari {source_ip}:{dest_port}")
        print(f"{'─'*70}")
        print(f"Payload: {payload[:100]}{'...' if len(payload) > 100 else ''}")
        print(f"{'─'*70}\n")
        
        # Scan payload
        result = self.scanner.scan(payload, source_ip, dest_port)
        
        # Display results
        if result['is_malicious']:
            print(f"⚠️  STATUS: MALICIOUS")
            print(f"🎯 Serangan terdeteksi: {len(result['attacks_detected'])}")
            
            for i, attack in enumerate(result['attacks_detected'], 1):
                print(f"\n   Serangan #{i}:")
                print(f"   - Tipe: {attack['type']}")
                print(f"   - Text: '{attack['matched_text']}'")
                print(f"   - Posisi: {attack['position']}")
            
            # Trigger response
            print(f"\n{'─'*70}")
            print("🚨 Memicu respon keamanan...")
            print(f"{'─'*70}")
            
            response = self.response_handler.respond(result)
            
            # Display alert
            if self.response_handler.alerts:
                latest_alert = self.response_handler.alerts[-1]
                self.response_handler.print_alert(latest_alert)
            
            print(f"Aksi yang diambil: {', '.join(response['actions_taken'])}")
            
        else:
            print(f"✅ STATUS: CLEAN")
            print(f"   Tidak ada serangan yang terdeteksi")
        
        print(f"\n{'─'*70}\n")
        
        return result
    
    def run_demo(self):
        """
        Jalankan demo dengan sample payloads
        """
        self.display_banner()
        
        print("🎬 Menjalankan Demo Mini IDS...\n")
        
        # Sample payloads - termasuk normal dan malicious
        test_payloads = [
            {
                'payload': "SELECT * FROM users WHERE username='admin'",
                'source_ip': '192.168.1.100',
                'dest_port': '3306',
                'description': 'Query SQL normal'
            },
            {
                'payload': "admin' OR '1'='1",
                'source_ip': '10.0.0.50',
                'dest_port': '80',
                'description': 'SQL Injection attempt'
            },
            {
                'payload': "<script>alert('XSS')</script>",
                'source_ip': '172.16.0.25',
                'dest_port': '443',
                'description': 'XSS Attack'
            },
            {
                'payload': "../../../../etc/passwd",
                'source_ip': '203.0.113.45',
                'dest_port': '80',
                'description': 'Path Traversal Attack'
            },
            {
                'payload': "user=test&comment=Hello World",
                'source_ip': '192.168.1.150',
                'dest_port': '80',
                'description': 'Normal form submission'
            },
            {
                'payload': "; cat /etc/passwd && whoami",
                'source_ip': '198.51.100.10',
                'dest_port': '22',
                'description': 'Command Injection'
            },
            {
                'payload': "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>",
                'source_ip': '203.0.113.100',
                'dest_port': '8080',
                'description': 'XXE Injection'
            },
        ]
        
        # Scan each payload
        for i, test in enumerate(test_payloads, 1):
            print(f"\n📦 Test Case #{i}: {test['description']}")
            self.scan_payload(
                test['payload'],
                test['source_ip'],
                test['dest_port']
            )
            
            if i < len(test_payloads):
                input("Tekan Enter untuk melanjutkan ke test berikutnya...")
        
        # Display statistics
        self.display_statistics()
    
    def display_statistics(self):
        """Tampilkan statistik hasil scanning"""
        stats = self.scanner.get_statistics()
        
        print(f"\n{'═'*70}")
        print(f"📊 STATISTIK SCANNING")
        print(f"{'═'*70}")
        print(f"Total Scan         : {stats['total_scans']}")
        print(f"Payload Malicious  : {stats['malicious_scans']}")
        print(f"Payload Clean      : {stats['clean_scans']}")
        print(f"Detection Rate     : {stats['detection_rate']:.2f}%")
        
        if stats['attack_types_detected']:
            print(f"\n{'─'*70}")
            print(f"Tipe Serangan yang Terdeteksi:")
            for attack_type, count in stats['attack_types_detected'].items():
                print(f"  • {attack_type}: {count} kali")
        
        blocked_ips = self.response_handler.get_blocked_ips()
        if blocked_ips:
            print(f"\n{'─'*70}")
            print(f"IP yang Diblokir:")
            for ip in blocked_ips:
                print(f"  🚫 {ip}")
        
        print(f"{'═'*70}\n")
    
    def interactive_mode(self):
        """Mode interaktif untuk testing manual"""
        self.display_banner()
        
        print("🔧 Mode Interaktif - Masukkan payload untuk di-scan")
        print("Ketik 'exit' untuk keluar, 'stats' untuk melihat statistik\n")
        
        while True:
            try:
                print("─" * 70)
                payload = input("📝 Masukkan payload: ").strip()
                
                if payload.lower() == 'exit':
                    print("\n👋 Terima kasih telah menggunakan Mini IDS!")
                    break
                
                if payload.lower() == 'stats':
                    self.display_statistics()
                    continue
                
                if not payload:
                    print("⚠️  Payload tidak boleh kosong!")
                    continue
                
                # Input tambahan
                source_ip = input("🌐 IP Sumber (default: 192.168.1.100): ").strip() or "192.168.1.100"
                dest_port = input("🔌 Port Tujuan (default: 80): ").strip() or "80"
                
                # Scan payload
                self.scan_payload(payload, source_ip, dest_port)
                
            except KeyboardInterrupt:
                print("\n\n👋 Terima kasih telah menggunakan Mini IDS!")
                break
            except Exception as e:
                print(f"\n❌ Error: {e}")

def main():
    """Main function"""
    ids = MiniIDS()
    
    if len(sys.argv) > 1 and sys.argv[1] == '--interactive':
        ids.interactive_mode()
    else:
        ids.run_demo()

if __name__ == "__main__":
    main()