"""
Mini IDS - DFA Engine
Implementasi Deterministic Finite Automaton untuk deteksi serangan
"""

import re
from enum import Enum

class DFAState(Enum):
    """State untuk DFA"""
    INITIAL = "INITIAL"
    SCANNING = "SCANNING"
    MATCHED = "MATCHED"
    REJECTED = "REJECTED"

class DFAEngine:
    """
    Engine DFA untuk mendeteksi pattern serangan
    """
    
    def __init__(self, signatures):
        self.signatures = signatures
        self.current_state = DFAState.INITIAL
        self.matches = []
        
    def reset(self):
        """Reset DFA ke state awal"""
        self.current_state = DFAState.INITIAL
        self.matches = []
    
    def transition(self, input_char):
        """
        Fungsi transisi state DFA
        Sederhana: INITIAL -> SCANNING -> MATCHED/REJECTED
        """
        if self.current_state == DFAState.INITIAL:
            self.current_state = DFAState.SCANNING
        # State lainnya ditangani oleh fungsi scan
    
    def scan_payload(self, payload):
        """
        Scan payload menggunakan DFA
        Return: list of detected attacks
        """
        self.reset()
        detected_attacks = []
        
        # Scan setiap karakter (simulasi DFA)
        for char in payload:
            self.transition(char)
        
        # Check against all signatures
        for attack_type, patterns in self.signatures.items():
            for pattern in patterns:
                matches = pattern.finditer(payload)
                for match in matches:
                    detected_attacks.append({
                        'type': attack_type,
                        'pattern': pattern.pattern,
                        'matched_text': match.group(),
                        'position': match.span(),
                        'payload': payload
                    })
                    self.current_state = DFAState.MATCHED
        
        if not detected_attacks:
            self.current_state = DFAState.REJECTED
        
        return detected_attacks
    
    def get_state(self):
        """Return current state"""
        return self.current_state
    
    def detailed_scan(self, payload):
        """
        Scan dengan detail lebih lengkap untuk debugging
        """
        result = {
            'payload': payload,
            'payload_length': len(payload),
            'initial_state': DFAState.INITIAL.value,
            'attacks_detected': [],
            'final_state': None,
            'is_malicious': False
        }
        
        # Lakukan scanning
        detected = self.scan_payload(payload)
        
        result['attacks_detected'] = detected
        result['final_state'] = self.current_state.value
        result['is_malicious'] = len(detected) > 0
        
        return result