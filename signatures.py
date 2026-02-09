"""
Mini IDS - Attack Signatures
Definisi signature serangan menggunakan Regular Expression
"""

import re

class AttackSignatures:
    """
    Kelas untuk menyimpan signature serangan cyber
    """
    
    def __init__(self):
        self.signatures = {
            'SQL_INJECTION': [
                r"(?i)(union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+table)",
                r"(?i)(\'\s*or\s*\'1\'\s*=\s*\'1|\'\s*or\s*1\s*=\s*1)",
                r"(?i)(exec\s*\(|execute\s+immediate)",
            ],
            'XSS': [
                r"(?i)(<script[^>]*>.*?</script>|<script[^>]*>)",
                r"(?i)(javascript:|onerror\s*=|onload\s*=|onclick\s*=)",
                r"(?i)(<iframe|<embed|<object)",
            ],
            'PATH_TRAVERSAL': [
                r"(\.\.\/|\.\.\\)",
                r"(?i)(\/etc\/passwd|\/etc\/shadow|c:\\windows)",
                r"(?i)(%2e%2e%2f|%2e%2e\/|\.\.%2f)",
            ],
            'COMMAND_INJECTION': [
                r"(?i)(;\s*cat\s+|;\s*ls\s+|;\s*rm\s+)",
                r"(?i)(\|\s*nc\s+|\|\s*netcat\s+)",
                r"(?i)(&&\s*whoami|;\s*id\b|`whoami`)",
            ],
            'LDAP_INJECTION': [
                r"(\*\)|\(\|)",
                r"(?i)(admin\*|administrator\*)",
            ],
            'XXE_INJECTION': [
                r"(?i)(<!DOCTYPE.*<!ENTITY)",
                r"(?i)(SYSTEM\s+[\"']file:///)",
            ],
        }
        
        # Compile semua regex untuk performa lebih baik
        self.compiled_signatures = {}
        for attack_type, patterns in self.signatures.items():
            self.compiled_signatures[attack_type] = [
                re.compile(pattern) for pattern in patterns
            ]
    
    def get_all_signatures(self):
        """Return semua signature yang sudah dikompilasi"""
        return self.compiled_signatures
    
    def get_signature(self, attack_type):
        """Return signature untuk tipe serangan tertentu"""
        return self.compiled_signatures.get(attack_type, [])
    
    def get_attack_types(self):
        """Return list semua tipe serangan"""
        return list(self.signatures.keys())