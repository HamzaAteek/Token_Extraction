"""
محرك الذكاء الاصطناعي الهجين - Hybrid AI Intelligence Engine
يستخدم التفكير الاحتمالي والتعلم من الأنماط السابقة
"""

import numpy as np
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from datetime import datetime
import json
import os
from pathlib import Path

try:
    from sklearn.cluster import DBSCAN
    from sklearn.preprocessing import StandardScaler
    from sklearn.metrics.pairwise import cosine_similarity
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    print("[!] Warning: scikit-learn not available. Using fallback methods.")

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False
    print("[!] Warning: networkx not available. Graph features disabled.")

try:
    import joblib
    HAS_JOBLIB = True
except ImportError:
    HAS_JOBLIB = False


class SecretKnowledgeBase:
    """قاعدة معرفة الأسرار - تتعلم من الأسرار السابقة"""
    
    def __init__(self, persistence_path: str = '.secret_kb'):
        self.persistence_path = Path(persistence_path)
        self.persistence_path.mkdir(exist_ok=True)
        
        # تخزين الأسرار السابقة
        self.observed_secrets = []  # List of feature vectors
        self.secret_outcomes = {}  # fingerprint -> outcome history
        self.high_impact_patterns = []  # Patterns that led to successful exploitation
        self.similarity_cache = {}  # Cache for similarity calculations
        
        # إحصائيات التعلم
        self.stats = {
            'total_observed': 0,
            'immediate_exploits': 0,
            'secondary_exploits': 0,
            'low_value': 0,
            'success_rate_by_type': defaultdict(lambda: {'success': 0, 'total': 0})
        }
        
        # تحميل البيانات المحفوظة
        self._load_knowledge_base()
    
    def add_observation(self, features: Dict, fingerprint: str, 
                        classification: str, outcome: Optional[str] = None):
        """إضافة ملاحظة جديدة للتعلم"""
        self.observed_secrets.append({
            'features': features,
            'fingerprint': fingerprint,
            'classification': classification,
            'timestamp': datetime.now().isoformat(),
            'outcome': outcome
        })
        
        # تحديث الإحصائيات
        self.stats['total_observed'] += 1
        if classification == 'IMMEDIATE_EXPLOIT':
            self.stats['immediate_exploits'] += 1
        elif classification == 'SECONDARY_EXPLOIT':
            self.stats['secondary_exploits'] += 1
        else:
            self.stats['low_value'] += 1
        
        # حفظ النتيجة إذا كانت متاحة
        if outcome:
            if fingerprint not in self.secret_outcomes:
                self.secret_outcomes[fingerprint] = []
            self.secret_outcomes[fingerprint].append({
                'outcome': outcome,
                'timestamp': datetime.now().isoformat()
            })
    
    def find_similar_secrets(self, features: Dict, top_k: int = 5) -> List[Dict]:
        """العثور على أسرار مشابهة من الماضي"""
        if not self.observed_secrets:
            return []
        
        # تحويل الميزات إلى متجه
        current_vector = self._features_to_vector(features)
        
        similarities = []
        for obs in self.observed_secrets:
            obs_vector = self._features_to_vector(obs['features'])
            
            # حساب التشابه (cosine similarity)
            if HAS_SKLEARN and len(current_vector) == len(obs_vector):
                similarity = cosine_similarity(
                    [current_vector], [obs_vector]
                )[0][0]
            else:
                # Fallback: dot product normalized
                similarity = self._simple_similarity(current_vector, obs_vector)
            
            similarities.append({
                'observation': obs,
                'similarity': float(similarity),
                'classification': obs['classification']
            })
        
        # ترتيب حسب التشابه
        similarities.sort(key=lambda x: x['similarity'], reverse=True)
        
        return similarities[:top_k]
    
    def _features_to_vector(self, features: Dict) -> np.ndarray:
        """تحويل الميزات إلى متجه رقمي"""
        vector = []
        
        # ميزات رقمية
        numeric_features = [
            'length', 'detection_confidence', 'entropy', 
            'context_score', 'reuse_count', 'normalization_steps_count'
        ]
        
        for feat in numeric_features:
            vector.append(float(features.get(feat, 0)))
        
        # ميزات منطقية (تحويل إلى 0/1)
        boolean_features = [
            'reused', 'has_special_chars', 'is_base64_like',
            'is_hex_like', 'has_dots', 'has_dashes', 'has_underscores'
        ]
        
        for feat in boolean_features:
            vector.append(1.0 if features.get(feat, False) else 0.0)
        
        # نوع السر (one-hot encoding مبسط)
        secret_type = features.get('secret_type', 'UNKNOWN')
        type_encoding = self._encode_secret_type(secret_type)
        vector.extend(type_encoding)
        
        return np.array(vector)
    
    def _encode_secret_type(self, secret_type: str) -> List[float]:
        """ترميز نوع السر (one-hot encoding مبسط)"""
        types = [
            'AWS', 'GCP', 'AZURE', 'OAUTH', 'JWT', 
            'SESSION', 'PRIVATE_KEY', 'WEBHOOK'
        ]
        
        encoding = [0.0] * len(types)
        for i, t in enumerate(types):
            if t in secret_type:
                encoding[i] = 1.0
                break
        
        return encoding
    
    def _simple_similarity(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """حساب تشابه بسيط (fallback)"""
        if len(vec1) != len(vec2):
            return 0.0
        
        dot_product = np.dot(vec1, vec2)
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)
        
        if norm1 == 0 or norm2 == 0:
            return 0.0
        
        return dot_product / (norm1 * norm2)
    
    def get_success_rate(self, secret_type: str) -> float:
        """الحصول على معدل النجاح لنوع سر معين"""
        stats = self.stats['success_rate_by_type'][secret_type]
        if stats['total'] == 0:
            return 0.5  # افتراض محايد
        return stats['success'] / stats['total']
    
    def _load_knowledge_base(self):
        """تحميل قاعدة المعرفة من الملف"""
        kb_file = self.persistence_path / 'knowledge_base.json'
        if kb_file.exists():
            try:
                with open(kb_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self.stats = data.get('stats', self.stats)
                    # يمكن تحميل المزيد من البيانات هنا
            except:
                pass
    
    def save_knowledge_base(self):
        """حفظ قاعدة المعرفة"""
        kb_file = self.persistence_path / 'knowledge_base.json'
        try:
            with open(kb_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'stats': self.stats,
                    'total_secrets': len(self.observed_secrets)
                }, f, indent=2)
        except:
            pass


class HybridAIDecisionEngine:
    """
    محرك القرار الذكي الهجين
    يستخدم التفكير الاحتمالي والتعلم من الأنماط
    """
    
    def __init__(self, knowledge_base_path: str = '.secret_kb'):
        self.kb = SecretKnowledgeBase(knowledge_base_path)
        
        # معاملات التفكير الاحتمالي
        self.probability_thresholds = {
            'IMMEDIATE_EXPLOIT': 0.75,
            'SECONDARY_EXPLOIT': 0.50,
            'LOW_VALUE': 0.25,
            'IGNORE': 0.10
        }
    
    def analyze_secret(self, secret: Dict, normalized_token: Dict, 
                      features: Dict) -> Dict:
        """
        تحليل شامل للسر باستخدام الذكاء الاصطناعي
        Returns: AI analysis with probabilistic reasoning
        """
        fingerprint = normalized_token.get('fingerprint', '')
        
        # البحث عن أسرار مشابهة
        similar_secrets = self.kb.find_similar_secrets(features, top_k=5)
        
        # حساب الاحتمالات
        probabilities = self._calculate_classification_probabilities(
            features, similar_secrets
        )
        
        # اتخاذ القرار بناءً على الاحتمالات
        classification, confidence = self._make_probabilistic_decision(probabilities)
        
        # تحديد المزود (بناءً على الميزات والسياق)
        provider = self._infer_provider(features, secret)
        
        # حساب قابلية الاستغلال (احتمالي)
        exploitability = self._calculate_probabilistic_exploitability(
            features, similar_secrets, probabilities
        )
        
        # تقدير ROI (احتمالي)
        attack_roi = self._estimate_probabilistic_roi(
            exploitability, features, similar_secrets
        )
        
        # استنتاج مستوى الصلاحيات ونطاق التأثير
        privilege, blast_radius = self._infer_privilege_and_blast_radius(
            features, secret
        )
        
        # إنشاء منطق القرار الاحتمالي
        decision_reasoning = self._generate_probabilistic_reasoning(
            classification, probabilities, similar_secrets, features, confidence
        )
        
        # حفظ الملاحظة للتعلم المستقبلي
        self.kb.add_observation(features, fingerprint, classification)
        
        return {
            'is_valid': probabilities.get('IGNORE', 0.0) < 0.5,
            'provider': provider,
            'exploitability_score': exploitability,
            'classification': classification,
            'attack_roi': attack_roi,
            'privilege_level': privilege,
            'blast_radius': blast_radius,
            'decision_reasoning': decision_reasoning,
            'probabilities': probabilities,
            'similar_secrets_count': len(similar_secrets),
            'ai_confidence': confidence
        }
    
    def _calculate_classification_probabilities(self, features: Dict, 
                                               similar_secrets: List[Dict]) -> Dict:
        """حساب احتمالات التصنيف"""
        probabilities = {
            'IMMEDIATE_EXPLOIT': 0.0,
            'SECONDARY_EXPLOIT': 0.0,
            'LOW_VALUE': 0.0,
            'IGNORE': 0.0
        }
        
        if not similar_secrets:
            # لا توجد بيانات سابقة - استخدام احتمالات أولية
            probabilities['SECONDARY_EXPLOIT'] = 0.4
            probabilities['LOW_VALUE'] = 0.4
            probabilities['IGNORE'] = 0.2
            return probabilities
        
        # حساب الاحتمالات بناءً على الأسرار المشابهة
        total_weight = 0.0
        weighted_classifications = defaultdict(float)
        
        for similar in similar_secrets:
            similarity = similar['similarity']
            classification = similar['classification']
            
            # وزن بناءً على التشابه
            weight = similarity ** 2  # تربيع للتأكيد على التشابه العالي
            weighted_classifications[classification] += weight
            total_weight += weight
        
        # تحويل الأوزان إلى احتمالات
        if total_weight > 0:
            for cls in probabilities:
                probabilities[cls] = weighted_classifications[cls] / total_weight
        
        # تعديل الاحتمالات بناءً على الميزات
        probabilities = self._adjust_probabilities_by_features(
            probabilities, features
        )
        
        # تطبيع الاحتمالات
        total_prob = sum(probabilities.values())
        if total_prob > 0:
            for cls in probabilities:
                probabilities[cls] /= total_prob
        
        return probabilities
    
    def _adjust_probabilities_by_features(self, probabilities: Dict, 
                                         features: Dict) -> Dict:
        """تعديل الاحتمالات بناءً على الميزات"""
        # زيادة احتمال IMMEDIATE_EXPLOIT إذا:
        # - ثقة عالية في الكشف
        # - entropy عالي
        # - إعادة استخدام
        confidence = features.get('detection_confidence', 0.0)
        entropy = features.get('entropy', 0.0)
        reused = features.get('reused', False)
        
        boost = 0.0
        if confidence > 0.8:
            boost += 0.15
        if entropy > 5.0:
            boost += 0.10
        if reused:
            boost += 0.10
        
        probabilities['IMMEDIATE_EXPLOIT'] = min(1.0, 
            probabilities['IMMEDIATE_EXPLOIT'] + boost)
        
        # تقليل احتمال IGNORE إذا كانت الميزات قوية
        if confidence > 0.5 and entropy > 3.0:
            probabilities['IGNORE'] *= 0.5
        
        return probabilities
    
    def _make_probabilistic_decision(self, probabilities: Dict) -> Tuple[str, float]:
        """اتخاذ قرار احتمالي"""
        # اختيار التصنيف بأعلى احتمال
        best_classification = max(probabilities.items(), key=lambda x: x[1])
        classification, probability = best_classification
        
        # الثقة = الاحتمال
        confidence = probability
        
        # إذا كان الاحتمال منخفض جداً، اختيار SECONDARY_EXPLOIT كبديل آمن
        if probability < 0.3:
            classification = 'SECONDARY_EXPLOIT'
            confidence = probabilities.get('SECONDARY_EXPLOIT', 0.3)
        
        return classification, confidence
    
    def _calculate_probabilistic_exploitability(self, features: Dict,
                                                similar_secrets: List[Dict],
                                                probabilities: Dict) -> int:
        """حساب قابلية الاستغلال (احتمالي)"""
        # بدء من احتمال IMMEDIATE_EXPLOIT
        base_score = probabilities.get('IMMEDIATE_EXPLOIT', 0.0) * 10
        
        # تعديل بناءً على الميزات
        confidence = features.get('detection_confidence', 0.0)
        entropy = features.get('entropy', 0.0)
        reused = features.get('reused', False)
        
        # تعديلات
        if confidence > 0.8:
            base_score += 1.5
        if entropy > 5.0:
            base_score += 1.0
        if reused:
            base_score += 0.5
        
        # تعديل بناءً على الأسرار المشابهة
        if similar_secrets:
            avg_similarity = np.mean([s['similarity'] for s in similar_secrets])
            if avg_similarity > 0.7:
                # أسرار مشابهة جداً - زيادة الثقة
                base_score += 1.0
        
        # تحويل إلى مقياس 1-10
        score = int(np.clip(base_score, 1, 10))
        return score
    
    def _estimate_probabilistic_roi(self, exploitability: int, features: Dict,
                                    similar_secrets: List[Dict]) -> str:
        """تقدير ROI احتمالي"""
        # حساب ROI بناءً على قابلية الاستغلال والميزات
        secret_type = features.get('secret_type', '')
        success_rate = self.kb.get_success_rate(secret_type)
        
        # ROI = exploitability * success_rate
        roi_score = exploitability * success_rate
        
        if roi_score >= 7.0:
            return 'VERY_HIGH'
        elif roi_score >= 5.0:
            return 'HIGH'
        elif roi_score >= 3.0:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _infer_provider(self, features: Dict, secret: Dict) -> str:
        """استنتاج المزود من الميزات"""
        secret_type = features.get('secret_type', '')
        
        if 'AWS' in secret_type:
            return 'Amazon Web Services'
        elif 'GCP' in secret_type or 'GOOGLE' in secret_type:
            return 'Google Cloud Platform'
        elif 'AZURE' in secret_type:
            return 'Microsoft Azure'
        elif 'OAUTH' in secret_type:
            # محاولة تحديد المزود من السياق
            value = secret.get('value', '')
            if 'google' in value.lower() or value.startswith('ya29.'):
                return 'Google OAuth'
            elif 'github' in value.lower():
                return 'GitHub OAuth'
            else:
                return 'Generic OAuth Provider'
        elif 'JWT' in secret_type:
            return 'JWT Token Provider'
        elif 'SESSION' in secret_type:
            return 'Application Session'
        elif 'WEBHOOK' in secret_type:
            return 'Webhook Service'
        else:
            return 'Unknown Provider'
    
    def _infer_privilege_and_blast_radius(self, features: Dict, 
                                          secret: Dict) -> Tuple[str, str]:
        """استنتاج مستوى الصلاحيات ونطاق التأثير"""
        secret_type = features.get('secret_type', '')
        
        # قواعد استنتاجية (يمكن تحسينها بالتعلم)
        if 'AWS' in secret_type or 'GCP' in secret_type or 'AZURE' in secret_type:
            privilege = 'high'
            blast_radius = 'org'
        elif 'PRIVATE_KEY' in secret_type:
            privilege = 'high'
            blast_radius = 'project'
        elif 'OAUTH' in secret_type or 'JWT' in secret_type:
            privilege = 'medium'
            blast_radius = 'user'
        elif 'SESSION' in secret_type:
            privilege = 'low'
            blast_radius = 'user'
        else:
            privilege = 'medium'
            blast_radius = 'project'
        
        return privilege, blast_radius
    
    def _generate_probabilistic_reasoning(self, classification: str,
                                         probabilities: Dict,
                                         similar_secrets: List[Dict],
                                         features: Dict,
                                         confidence: float) -> Dict:
        """إنشاء منطق قرار احتمالي قابل للشرح"""
        reasoning = []
        uncertainty = 1.0 - confidence
        
        # السبب الرئيسي
        if similar_secrets:
            top_similar = similar_secrets[0]
            similarity = top_similar['similarity']
            similar_class = top_similar['classification']
            
            reasoning.append(
                f"This token closely resembles {similar_class} tokens previously "
                f"observed (similarity: {similarity:.2%}). "
                f"Similar cases resulted in {similar_class} classification "
                f"with approximately {similarity*100:.0f}% pattern match."
            )
        else:
            reasoning.append(
                "No similar tokens found in knowledge base. "
                "Classification based on feature analysis."
            )
        
        # ذكر عدم اليقين
        if uncertainty > 0.2:
            reasoning.append(
                f"Uncertainty level: {uncertainty:.1%}. "
                "Consider additional validation before exploitation."
            )
        
        # مسارين بديلين
        alternative_paths = []
        
        # ترتيب الاحتمالات
        sorted_probs = sorted(probabilities.items(), key=lambda x: x[1], reverse=True)
        
        # المسار البديل الأول (ثاني أعلى احتمال)
        if len(sorted_probs) > 1:
            alt1_class, alt1_prob = sorted_probs[1]
            alternative_paths.append({
                'path': alt1_class,
                'confidence': alt1_prob,
                'reason': f"Second most probable classification ({alt1_prob:.1%} probability)"
            })
        
        # المسار البديل الثاني (ثالث أعلى احتمال أو IGNORE)
        if len(sorted_probs) > 2:
            alt2_class, alt2_prob = sorted_probs[2]
        else:
            alt2_class = 'IGNORE'
            alt2_prob = probabilities.get('IGNORE', 0.1)
        
        alternative_paths.append({
            'path': alt2_class,
            'confidence': alt2_prob,
            'reason': f"Alternative classification with {alt2_prob:.1%} probability"
        })
        
        return {
            'chosen_path': classification,
            'reasoning': reasoning,
            'alternative_paths': alternative_paths,
            'system_confidence': confidence,
            'uncertainty': uncertainty,
            'probabilities': probabilities
        }
    
    def save_knowledge(self):
        """حفظ قاعدة المعرفة"""
        self.kb.save_knowledge_base()


# Alias for backward compatibility
AIDecisionEngine = HybridAIDecisionEngine
