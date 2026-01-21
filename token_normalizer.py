"""
معالج توحيد الرموز - Token Normalizer Module
يقوم بتوحيد الرموز المكتشفة إلى صيغة موحدة وإزالة الضوضاء
"""

import re
import hashlib
import base64
from typing import Dict, Optional, Tuple


class TokenNormalizer:
    """معالج توحيد الرموز - يحول الرموز إلى صيغة موحدة"""
    
    def __init__(self):
        # أنماط لإزالة البادئات الشائعة
        self.prefix_patterns = [
            r'^bearer\s+',
            r'^token\s*[:=]\s*',
            r'^secret\s*[:=]\s*',
            r'^key\s*[:=]\s*',
            r'^api[_-]?key\s*[:=]\s*',
            r'^access[_-]?token\s*[:=]\s*',
            r'^auth[_-]?token\s*[:=]\s*',
        ]
        
        # أنماط لإزالة علامات الاقتباس
        self.quote_patterns = [
            r'^["\']',
            r'["\']$',
            r'^`',
            r'`$',
        ]
        
        # أنماط لإزالة المسافات البيضاء
        self.whitespace_patterns = [
            r'\s+',
            r'\n',
            r'\r',
            r'\t',
        ]
    
    def normalize_token(self, raw_value: str, secret_type: str) -> Dict:
        """
        توحيد الرمز إلى صيغة موحدة
        Returns: normalized token dict with canonical form and fingerprint
        """
        if not raw_value:
            return {
                'canonical': '',
                'fingerprint': '',
                'normalized_length': 0,
                'normalization_applied': []
            }
        
        original = raw_value
        normalization_steps = []
        
        # إزالة البادئات
        for pattern in self.prefix_patterns:
            if re.search(pattern, original, re.I):
                original = re.sub(pattern, '', original, flags=re.I)
                normalization_steps.append(f'removed_prefix_{pattern}')
        
        # إزالة علامات الاقتباس
        for pattern in self.quote_patterns:
            if re.search(pattern, original):
                original = re.sub(pattern, '', original)
                normalization_steps.append(f'removed_quotes')
        
        # إزالة المسافات البيضاء
        for pattern in self.whitespace_patterns:
            if re.search(pattern, original):
                original = re.sub(pattern, '', original)
                normalization_steps.append('removed_whitespace')
        
        # تنظيف إضافي حسب نوع السر
        canonical = self._type_specific_normalization(original, secret_type)
        
        if canonical != original:
            normalization_steps.append('type_specific_cleanup')
        
        # إنشاء بصمة مستقرة للرمز
        fingerprint = self._generate_fingerprint(canonical, secret_type)
        
        return {
            'canonical': canonical,
            'fingerprint': fingerprint,
            'normalized_length': len(canonical),
            'normalization_applied': normalization_steps,
            'original_length': len(raw_value)
        }
    
    def _type_specific_normalization(self, value: str, secret_type: str) -> str:
        """تنظيف إضافي حسب نوع السر"""
        # JWT tokens - إزالة أي نص إضافي
        if 'JWT' in secret_type:
            # JWT يجب أن يكون بصيغة header.payload.signature
            parts = value.split('.')
            if len(parts) >= 3:
                return '.'.join(parts[:3])  # أخذ أول 3 أجزاء فقط
        
        # OAuth tokens - إزالة أي معاملات إضافية
        if 'OAUTH' in secret_type:
            # OAuth tokens قد تحتوي على معاملات إضافية
            if '?' in value:
                value = value.split('?')[0]
            if '&' in value:
                value = value.split('&')[0]
        
        # Base64 - محاولة تنظيف padding
        if len(value) > 0 and value[-1] == '=':
            # إزالة padding زائد
            while value.endswith('=') and len(value) > 1:
                test_value = value[:-1]
                try:
                    base64.b64decode(test_value + '==')
                    value = test_value
                except:
                    break
        
        # Private keys - إزالة أي نص قبل أو بعد المفتاح
        if 'PRIVATE_KEY' in secret_type:
            # البحث عن بداية المفتاح
            begin_match = re.search(r'-----BEGIN.*?-----', value, re.DOTALL)
            end_match = re.search(r'-----END.*?-----', value, re.DOTALL)
            if begin_match and end_match:
                start = begin_match.start()
                end = end_match.end()
                value = value[start:end]
        
        return value.strip()
    
    def _generate_fingerprint(self, canonical: str, secret_type: str) -> str:
        """
        إنشاء بصمة مستقرة للرمز
        يستخدم hash مع نوع السر لتمكين المقارنة
        """
        if not canonical:
            return ''
        
        # دمج نوع السر مع القيمة الموحدة
        combined = f"{secret_type}:{canonical}"
        
        # استخدام SHA256 للبصمة
        fingerprint = hashlib.sha256(combined.encode('utf-8')).hexdigest()
        
        # إرجاع أول 16 حرف للبصمة (كافية للمقارنة)
        return fingerprint[:16]
    
    def compare_tokens(self, token1: Dict, token2: Dict) -> Tuple[bool, float]:
        """
        مقارنة رمزين لتحديد إذا كانا متطابقين
        Returns: (is_match, similarity_score)
        """
        fp1 = token1.get('fingerprint', '')
        fp2 = token2.get('fingerprint', '')
        
        # مقارنة مباشرة بالبصمة
        if fp1 and fp2 and fp1 == fp2:
            return (True, 1.0)
        
        # مقارنة بالصيغة الموحدة
        canonical1 = token1.get('canonical', '')
        canonical2 = token2.get('canonical', '')
        
        if canonical1 == canonical2:
            return (True, 1.0)
        
        # حساب التشابه (Levenshtein-like)
        similarity = self._calculate_similarity(canonical1, canonical2)
        
        # اعتبار متطابق إذا التشابه > 0.95
        is_match = similarity > 0.95
        
        return (is_match, similarity)
    
    def _calculate_similarity(self, str1: str, str2: str) -> float:
        """حساب درجة التشابه بين سلسلتين"""
        if not str1 or not str2:
            return 0.0
        
        if str1 == str2:
            return 1.0
        
        # حساب المسافة (Levenshtein distance)
        distance = self._levenshtein_distance(str1, str2)
        max_len = max(len(str1), len(str2))
        
        if max_len == 0:
            return 1.0
        
        similarity = 1.0 - (distance / max_len)
        return max(0.0, similarity)
    
    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """حساب مسافة Levenshtein"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]
    
    def extract_features(self, normalized_token: Dict, secret_type: str, 
                        detection_metadata: Dict) -> Dict:
        """
        استخراج الميزات من الرمز الموحد
        يتم استخدام هذه الميزات في طبقة AI
        """
        canonical = normalized_token.get('canonical', '')
        
        features = {
            # ميزات أساسية
            'length': len(canonical),
            'secret_type': secret_type,
            'fingerprint': normalized_token.get('fingerprint', ''),
            
            # ميزات من metadata الكشف
            'detection_confidence': detection_metadata.get('confidence', 0.0),
            'entropy': detection_metadata.get('entropy', 0.0),
            'context_score': detection_metadata.get('context_score', 0),
            'reused': detection_metadata.get('reused', False),
            'reuse_count': detection_metadata.get('reuse_count', 1),
            
            # ميزات الرمز نفسه
            'has_special_chars': bool(re.search(r'[^A-Za-z0-9+/=.-]', canonical)),
            'is_base64_like': self._is_base64_like(canonical),
            'is_hex_like': self._is_hex_like(canonical),
            'has_dots': '.' in canonical,
            'has_dashes': '-' in canonical,
            'has_underscores': '_' in canonical,
            
            # معلومات التوحيد
            'normalization_steps_count': len(normalized_token.get('normalization_applied', [])),
        }
        
        return features
    
    def _is_base64_like(self, value: str) -> bool:
        """التحقق إذا كانت القيمة تشبه Base64"""
        if not value:
            return False
        base64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
        value_chars = set(value)
        return len(value_chars - base64_chars) == 0
    
    def _is_hex_like(self, value: str) -> bool:
        """التحقق إذا كانت القيمة تشبه Hex"""
        if not value:
            return False
        hex_chars = set('0123456789abcdefABCDEF')
        value_chars = set(value.lower())
        return len(value_chars - hex_chars) == 0

