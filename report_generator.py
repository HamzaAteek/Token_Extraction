"""
مولد التقارير - Report Generator
يولد تقارير JSON قابلة للاستخدام
"""

import json
from typing import Dict, List
from datetime import datetime


class ReportGenerator:
    """مولد التقارير - يصدر تقارير استغلالية"""
    
    def __init__(self, silent_mode: bool = False):
        self.silent_mode = silent_mode
        self.reports = []
    
    def mask_secret(self, secret_value: str, mask_length: int = 8) -> str:
        """إخفاء السر (OPSEC)"""
        if not secret_value:
            return ""
        
        if len(secret_value) <= mask_length:
            return "*" * len(secret_value)
        
        # إظهار أول 4 أحرف وآخر 4 أحرف
        visible_start = secret_value[:4]
        visible_end = secret_value[-4:] if len(secret_value) > 8 else ""
        masked_middle = "*" * (len(secret_value) - len(visible_start) - len(visible_end))
        
        return f"{visible_start}{masked_middle}{visible_end}"
    
    def generate_report_entry(self, secret: Dict, ai_analysis: Dict, 
                            exploit_intel: Dict, source_info: Dict) -> Dict:
        """إنشاء تقرير لسر واحد"""
        secret_type = secret.get('secret_type', 'Unknown')
        secret_value = secret.get('value', '')
        
        # إخفاء السر
        masked_value = self.mask_secret(secret_value)
        
        # تجميع المعلومات
        report = {
            "secret_type": secret_type,
            "masked_value": masked_value,
            "source": source_info.get('source', 'unknown'),
            "file": source_info.get('file', 'unknown'),
            "commit": source_info.get('commit', 'N/A'),
            "entropy": round(secret.get('entropy', 0), 2),
            "ai_decision": ai_analysis.get('classification', 'LOW_VALUE'),
            "attack_path": exploit_intel.get('attack_path', 'Unknown'),
            "impact": exploit_intel.get('impact', 'Unknown'),
            "priority": exploit_intel.get('priority', 'MEDIUM'),
            "exploitability_score": ai_analysis.get('exploitability_score', 1),
            "provider": ai_analysis.get('provider', 'Unknown'),
            "privilege_level": ai_analysis.get('privilege_level', 'low'),
            "blast_radius": ai_analysis.get('blast_radius', 'user'),
            "attack_roi": ai_analysis.get('attack_roi', 'LOW'),
            "confidence": round(secret.get('confidence', 0), 2),
            "reused": secret.get('reused', False),
            "reuse_count": secret.get('reuse_count', 1),
            "decision_reasoning": ai_analysis.get('decision_reasoning', {}),
            "probabilities": ai_analysis.get('probabilities', {}),
            "ai_confidence": ai_analysis.get('ai_confidence', 0.0),
            "uncertainty": ai_analysis.get('decision_reasoning', {}).get('uncertainty', 0.0),
            "similar_secrets_count": ai_analysis.get('similar_secrets_count', 0),
            "exploitation_notes": exploit_intel.get('exploitation_notes', []),
            "next_steps": exploit_intel.get('next_steps', []),
            "attack_chains": exploit_intel.get('attack_chains', []),
            "exploitability_confidence": exploit_intel.get('exploitability_confidence', 0.0),
            "timestamp": datetime.now().isoformat()
        }
        
        return report
    
    def generate_summary(self, reports: List[Dict]) -> Dict:
        """إنشاء ملخص للتقارير"""
        total_secrets = len(reports)
        
        # إحصائيات التصنيف
        immediate_exploit = sum(1 for r in reports if r.get('ai_decision') == 'IMMEDIATE_EXPLOIT')
        secondary_exploit = sum(1 for r in reports if r.get('ai_decision') == 'SECONDARY_EXPLOIT')
        low_value = sum(1 for r in reports if r.get('ai_decision') == 'LOW_VALUE')
        
        # إحصائيات الأولوية
        critical = sum(1 for r in reports if r.get('priority') == 'CRITICAL')
        high = sum(1 for r in reports if r.get('priority') == 'HIGH')
        medium = sum(1 for r in reports if r.get('priority') == 'MEDIUM')
        
        # متوسط قابلية الاستغلال
        avg_exploitability = sum(r.get('exploitability_score', 0) for r in reports) / total_secrets if total_secrets > 0 else 0
        
        # الأسرار المعاد استخدامها
        reused_secrets = sum(1 for r in reports if r.get('reused', False))
        
        return {
            "total_secrets_found": total_secrets,
            "immediate_exploit": immediate_exploit,
            "secondary_exploit": secondary_exploit,
            "low_value": low_value,
            "critical_priority": critical,
            "high_priority": high,
            "medium_priority": medium,
            "average_exploitability": round(avg_exploitability, 2),
            "reused_secrets": reused_secrets,
            "generation_timestamp": datetime.now().isoformat()
        }
    
    def generate_full_report(self, all_reports: List[Dict], output_file: str = None) -> str:
        """إنشاء تقرير كامل"""
        # ترتيب حسب الأولوية
        priority_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_reports = sorted(all_reports, 
                              key=lambda x: (priority_order.get(x.get('priority', 'MEDIUM'), 2),
                                           -x.get('exploitability_score', 0)))
        
        # إنشاء الملخص
        summary = self.generate_summary(sorted_reports)
        
        # التقرير الكامل
        full_report = {
            "summary": summary,
            "findings": sorted_reports
        }
        
        # تحويل إلى JSON
        report_json = json.dumps(full_report, indent=2, ensure_ascii=False)
        
        # حفظ الملف إذا طُلب
        if output_file:
            try:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(report_json)
                if not self.silent_mode:
                    print(f"[+] Report saved to: {output_file}")
            except Exception as e:
                if not self.silent_mode:
                    print(f"[-] Error saving report: {e}")
        
        return report_json
    
    def print_report_summary(self, summary: Dict):
        """طباعة ملخص التقرير (إذا لم يكن silent mode)"""
        if self.silent_mode:
            return
        
        print("\n" + "="*60)
        print("EXPLOITATION INTELLIGENCE SUMMARY")
        print("="*60)
        print(f"Total Secrets Found: {summary['total_secrets_found']}")
        print(f"\nClassification:")
        print(f"  IMMEDIATE_EXPLOIT: {summary['immediate_exploit']}")
        print(f"  SECONDARY_EXPLOIT: {summary['secondary_exploit']}")
        print(f"  LOW_VALUE: {summary['low_value']}")
        print(f"\nPriority:")
        print(f"  CRITICAL: {summary['critical_priority']}")
        print(f"  HIGH: {summary['high_priority']}")
        print(f"  MEDIUM: {summary['medium_priority']}")
        print(f"\nAverage Exploitability: {summary['average_exploitability']}/10")
        print(f"Reused Secrets: {summary['reused_secrets']}")
        print("="*60 + "\n")

