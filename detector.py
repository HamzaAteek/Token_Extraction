"""
كاشف الأسرار - Detector Module
طبقات الكشف الأربع: Regex → Entropy → Context → Historical
"""

import re
import math
import base64
import binascii
from typing import List, Dict, Tuple, Optional
from collections import Counter


class Layer1RegexDetector:
    """الطبقة الأولى - كشف عدواني باستخدام Regex"""
    
    def __init__(self):
        # أنماط AWS
        self.aws_patterns = {
            'AWS_ACCESS_KEY_ID': re.compile(r'AKIA[0-9A-Z]{16}'),
            'AWS_SECRET_ACCESS_KEY': re.compile(r'aws[_\s]?secret[_\s]?access[_\s]?key[=:]\s*([A-Za-z0-9/+=]{40})', re.I),
        }
        
        # أنماط GCP
        self.gcp_patterns = {
            'GCP_SERVICE_ACCOUNT': re.compile(r'["\']type["\']\s*:\s*["\']service_account["\']'),
            'GCP_PRIVATE_KEY': re.compile(r'-----BEGIN PRIVATE KEY-----'),
        }
        
        # أنماط Azure
        self.azure_patterns = {
            'AZURE_CLIENT_SECRET': re.compile(r'["\']clientSecret["\']\s*:\s*["\']([^"\']+)["\']'),
        }
        
        # أنماط OAuth
        self.oauth_patterns = {
            'OAUTH_BEARER': re.compile(r'bearer\s+([A-Za-z0-9\-._~+/]+=*)', re.I),
            'OAUTH_TOKEN': re.compile(r'ya29\.[A-Za-z0-9\-_]+'),
            'OAUTH_ACCESS_TOKEN': re.compile(r'access[_\s]?token[=:]\s*([A-Za-z0-9\-._~+/]+=*)', re.I),
        }
        
        # أنماط JWT
        self.jwt_patterns = {
            'JWT_TOKEN': re.compile(r'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*'),
        }
        
        # أنماط Session Tokens
        self.session_patterns = {
            'SESSION_TOKEN': re.compile(r'session[_\s]?token[=:]\s*([A-Za-z0-9+/=]{20,})', re.I),
            'SESSION_ID': re.compile(r'session[_\s]?id[=:]\s*([A-Za-z0-9+/=]{20,})', re.I),
        }
        
        # أنماط Private Keys
        self.private_key_patterns = {
            'RSA_PRIVATE_KEY': re.compile(r'-----BEGIN RSA PRIVATE KEY-----'),
            'SSH_PRIVATE_KEY': re.compile(r'-----BEGIN (?:DSA|EC|OPENSSH) PRIVATE KEY-----'),
            'PEM_PRIVATE_KEY': re.compile(r'-----BEGIN PRIVATE KEY-----'),
        }
        
        # أنماط Base64/Hex
        self.encoded_patterns = {
            'BASE64_SECRET': re.compile(r'[A-Za-z0-9+/]{32,}={0,2}'),
            'HEX_SECRET': re.compile(r'[0-9a-fA-F]{32,}'),
        }
        
        # أنماط Webhooks
        self.webhook_patterns = {
            'WEBHOOK_URL': re.compile(r'webhook[_\s]?url[=:]\s*([^\s]+)', re.I),
            'WEBHOOK_SECRET': re.compile(r'webhook[_\s]?secret[=:]\s*([A-Za-z0-9+/=]{20,})', re.I),
        }
    
    def detect(self, content: str) -> List[Dict]:
        """تنفيذ الكشف باستخدام Regex"""
        findings = []
        
        all_patterns = {
            **self.aws_patterns,
            **self.gcp_patterns,
            **self.azure_patterns,
            **self.oauth_patterns,
            **self.jwt_patterns,
            **self.session_patterns,
            **self.private_key_patterns,
            **self.encoded_patterns,
            **self.webhook_patterns,
        }
        
        for secret_type, pattern in all_patterns.items():
            matches = pattern.finditer(content)
            for match in matches:
                secret_value = match.group(1) if match.groups() else match.group(0)
                findings.append({
                    'secret_type': secret_type,
                    'value': secret_value,
                    'position': match.start(),
                    'confidence': 0.7,  # ثقة أولية
                    'layer': 'regex'
                })
        
        return findings


class Layer2EntropyDetector:
    """الطبقة الثانية - حساب Entropy"""
    
    @staticmethod
    def shannon_entropy(data: str) -> float:
        """حساب Shannon Entropy"""
        if not data:
            return 0.0
        
        # حساب تكرار الأحرف
        counter = Counter(data)
        length = len(data)
        
        # حساب Entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    @staticmethod
    def is_likely_hash(value: str) -> bool:
        """التحقق إذا كانت القيمة hash (MD5, SHA1, SHA256)"""
        hash_lengths = {32, 40, 64}  # MD5, SHA1, SHA256
        return len(value) in hash_lengths and value.isalnum()
    
    @staticmethod
    def is_likely_uuid(value: str) -> bool:
        """التحقق إذا كانت القيمة UUID"""
        uuid_pattern = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
        return bool(uuid_pattern.match(value))
    
    def detect(self, content: str, regex_findings: List[Dict]) -> List[Dict]:
        """تحسين النتائج باستخدام Entropy"""
        enhanced_findings = []
        
        for finding in regex_findings:
            value = finding['value']
            
            # حساب Entropy
            entropy = self.shannon_entropy(value)
            
            # تصفية Hashes و UUIDs
            if self.is_likely_hash(value) or self.is_likely_uuid(value):
                finding['confidence'] *= 0.3  # تقليل الثقة
                finding['entropy'] = entropy
                finding['filtered'] = True
            else:
                # زيادة الثقة بناءً على Entropy
                if entropy > 4.0:
                    finding['confidence'] = min(1.0, finding['confidence'] + 0.2)
                finding['entropy'] = entropy
                finding['filtered'] = False
            
            enhanced_findings.append(finding)
        
        return enhanced_findings


class Layer3ContextDetector:
    """الطبقة الثالثة - تحليل السياق"""
    
    def __init__(self):
        # كلمات مفتاحية تزيد الثقة
        self.high_confidence_keywords = [
            'token', 'secret', 'key', 'auth', 'bearer',
            'password', 'session', 'oauth', 'private',
            'api_key', 'access_token', 'refresh_token',
            'credential', 'authentication'
        ]
        
        # كلمات مفتاحية تقلل الثقة
        self.low_confidence_keywords = [
            'example', 'test', 'dummy', 'placeholder',
            'sample', 'demo', 'fake'
        ]
    
    def detect(self, content: str, findings: List[Dict]) -> List[Dict]:
        """تحسين النتائج بناءً على السياق"""
        enhanced_findings = []
        
        content_lower = content.lower()
        
        for finding in findings:
            if finding.get('filtered', False):
                continue
            
            position = finding.get('position', 0)
            
            # استخراج السياق (50 حرف قبل وبعد)
            start = max(0, position - 50)
            end = min(len(content), position + len(finding['value']) + 50)
            context = content_lower[start:end]
            
            # فحص الكلمات المفتاحية
            high_score = sum(1 for keyword in self.high_confidence_keywords if keyword in context)
            low_score = sum(1 for keyword in self.low_confidence_keywords if keyword in context)
            
            # تعديل الثقة
            confidence_boost = min(0.3, high_score * 0.1)
            confidence_penalty = min(0.5, low_score * 0.2)
            
            finding['confidence'] = max(0.0, min(1.0, 
                finding['confidence'] + confidence_boost - confidence_penalty))
            finding['context_score'] = high_score - low_score
            
            enhanced_findings.append(finding)
        
        return enhanced_findings


class Layer4HistoricalDetector:
    """الطبقة الرابعة - تحليل تاريخي وإعادة الاستخدام"""
    
    def __init__(self):
        self.secret_history = {}  # تتبع الأسرار عبر الوقت
        self.reuse_map = {}  # تتبع إعادة استخدام الأسرار
    
    def detect(self, findings: List[Dict], file_path: str) -> List[Dict]:
        """تحليل تاريخي للأسرار"""
        enhanced_findings = []
        
        for finding in findings:
            value = finding['value']
            secret_type = finding['secret_type']
            
            # تتبع إعادة الاستخدام
            if value in self.reuse_map:
                self.reuse_map[value].append(file_path)
                finding['reused'] = True
                finding['reuse_count'] = len(self.reuse_map[value])
                finding['confidence'] = min(1.0, finding['confidence'] + 0.1)
            else:
                self.reuse_map[value] = [file_path]
                finding['reused'] = False
                finding['reuse_count'] = 1
            
            # تتبع التاريخ
            if value not in self.secret_history:
                self.secret_history[value] = {
                    'first_seen': finding.get('timestamp', 'unknown'),
                    'files': [file_path],
                    'type': secret_type
                }
            
            finding['historical_data'] = self.secret_history[value]
            enhanced_findings.append(finding)
        
        return enhanced_findings


class MasterDetector:
    """
    الكاشف الرئيسي - يجمع جميع الطبقات
    هذا المكون مسؤول فقط عن الكشف والتصنيف - لا يتخذ قرارات استغلالية
    """
    
    def __init__(self):
        self.layer1 = Layer1RegexDetector()
        self.layer2 = Layer2EntropyDetector()
        self.layer3 = Layer3ContextDetector()
        self.layer4 = Layer4HistoricalDetector()
    
    def detect(self, content: str, file_path: str = '') -> List[Dict]:
        """
        تنفيذ الكشف عبر جميع الطبقات
        Returns: List of detected secrets with metadata (NO exploitation decisions)
        """
        # الطبقة 1: Regex
        findings = self.layer1.detect(content)
        
        if not findings:
            return []
        
        # الطبقة 2: Entropy
        findings = self.layer2.detect(content, findings)
        
        # تصفية النتائج منخفضة الثقة (فقط للكشف، ليس للقرار)
        findings = [f for f in findings if f.get('confidence', 0) > 0.3]
        
        # الطبقة 3: Context
        findings = self.layer3.detect(content, findings)
        
        # الطبقة 4: Historical
        findings = self.layer4.detect(findings, file_path)
        
        # إضافة timestamp و metadata للكشف فقط
        from datetime import datetime
        for finding in findings:
            finding['timestamp'] = datetime.now().isoformat()
            # إضافة metadata للكشف (لا قرارات استغلالية)
            finding['detection_metadata'] = {
                'confidence': finding.get('confidence', 0.0),
                'entropy': finding.get('entropy', 0.0),
                'context_score': finding.get('context_score', 0),
                'reused': finding.get('reused', False),
                'reuse_count': finding.get('reuse_count', 1),
                'layer': finding.get('layer', 'unknown')
            }
        
        return findings

