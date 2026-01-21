"""
الإطار الرئيسي - Main Framework
نقطة الدخول الرئيسية للإطار
"""

import argparse
import sys
from pathlib import Path
from scanner import MasterScanner
from detector import MasterDetector
from token_normalizer import TokenNormalizer
from ai_engine import HybridAIDecisionEngine
from exploit_advisor import IntelligentExploitAdvisor
from report_generator import ReportGenerator


class SecretExploitationFramework:
    """الإطار الرئيسي لاستغلال الأسرار"""
    
    def __init__(self, target_path: str, silent_mode: bool = False):
        self.target_path = target_path
        self.silent_mode = silent_mode
        
        # تهيئة المكونات - Hybrid Intelligence Architecture
        self.scanner = MasterScanner(target_path)
        self.detector = MasterDetector()  # Rule-based detection only
        self.token_normalizer = TokenNormalizer()  # NEW: Token normalization
        self.ai_engine = HybridAIDecisionEngine()  # Non-rule-based AI
        self.exploit_advisor = IntelligentExploitAdvisor()  # Graph-based reasoning
        self.report_generator = ReportGenerator(silent_mode=silent_mode)
        
        self.all_findings = []
    
    def run(self) -> str:
        """تنفيذ الإطار بالكامل"""
        if not self.silent_mode:
            print("[*] Starting Secret Exploitation Framework...")
            print(f"[*] Target: {self.target_path}")
        
        # المرحلة 1: المسح
        if not self.silent_mode:
            print("\n[+] Phase 1: Scanning for secrets...")
        scanned_content = self.scanner.scan_all()
        
        if not self.silent_mode:
            print(f"[+] Scanned {len(scanned_content)} files/artifacts")
        
        # المرحلة 2: الكشف
        if not self.silent_mode:
            print("\n[+] Phase 2: Detecting secrets...")
        
        all_secrets = []
        for item in scanned_content:
            content = item.get('content', '')
            file_path = item.get('file', 'unknown')
            source = item.get('source', 'unknown')
            
            # الكشف عن الأسرار
            detected_secrets = self.detector.detect(content, file_path)
            
            for secret in detected_secrets:
                secret['source_info'] = {
                    'source': source,
                    'file': file_path,
                    'commit': 'N/A'  # يمكن استخراجه من Git إذا كان متاحاً
                }
                all_secrets.append(secret)
        
        if not self.silent_mode:
            print(f"[+] Detected {len(all_secrets)} potential secrets")
        
        # المرحلة 3: توحيد الرموز (NEW)
        if not self.silent_mode:
            print("\n[+] Phase 3: Normalizing tokens...")
        
        normalized_secrets = []
        for secret in all_secrets:
            # توحيد الرمز
            raw_value = secret.get('value', '')
            secret_type = secret.get('secret_type', '')
            normalized_token = self.token_normalizer.normalize_token(
                raw_value, secret_type
            )
            secret['normalized_token'] = normalized_token
            secret['fingerprint'] = normalized_token.get('fingerprint', '')
            normalized_secrets.append(secret)
        
        if not self.silent_mode:
            print(f"[+] Normalized {len(normalized_secrets)} tokens")
        
        # المرحلة 4: استخراج الميزات والتحليل الذكي
        if not self.silent_mode:
            print("\n[+] Phase 4: Feature extraction & AI-powered analysis...")
        
        analyzed_secrets = []
        for secret in normalized_secrets:
            # استخراج الميزات
            normalized_token = secret.get('normalized_token', {})
            detection_metadata = secret.get('detection_metadata', {})
            features = self.token_normalizer.extract_features(
                normalized_token, secret.get('secret_type', ''), detection_metadata
            )
            secret['features'] = features
            
            # تحليل AI (غير قائم على القواعد)
            ai_analysis = self.ai_engine.analyze_secret(
                secret, normalized_token, features
            )
            secret['ai_analysis'] = ai_analysis
            
            analyzed_secrets.append(secret)
        
        # المرحلة 5: توليد معلومات الاستغلال (مع سلاسل الهجمات)
        if not self.silent_mode:
            print("\n[+] Phase 5: Generating exploitation intelligence...")
        
        for secret in analyzed_secrets:
            # معلومات الاستغلال (مع جميع الأسرار لبناء الرسوم البيانية)
            exploit_intel = self.exploit_advisor.generate_exploitation_intelligence(
                secret, secret.get('ai_analysis', {}), analyzed_secrets
            )
            secret['exploit_intel'] = exploit_intel
        
        # المرحلة 6: توليد التقارير
        if not self.silent_mode:
            print("\n[+] Phase 6: Generating reports...")
        
        reports = []
        for secret in analyzed_secrets:
            source_info = secret.get('source_info', {})
            ai_analysis = secret.get('ai_analysis', {})
            exploit_intel = secret.get('exploit_intel', {})
            
            report_entry = self.report_generator.generate_report_entry(
                secret, ai_analysis, exploit_intel, source_info
            )
            reports.append(report_entry)
        
        # إنشاء التقرير الكامل
        full_report = self.report_generator.generate_full_report(reports)
        
        # طباعة الملخص
        summary = self.report_generator.generate_summary(reports)
        self.report_generator.print_report_summary(summary)
        
        # حفظ قاعدة المعرفة للتعلم المستقبلي
        try:
            self.ai_engine.save_knowledge()
        except:
            pass
        
        return full_report


def main():
    """الدالة الرئيسية"""
    parser = argparse.ArgumentParser(
        description='Hybrid AI Red Team Secret Exploitation Framework',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py /path/to/target
  python main.py /path/to/target --output report.json
  python main.py /path/to/target --silent --output report.json
        """
    )
    
    parser.add_argument('target', help='Target path to scan (directory, git repo, etc.)')
    parser.add_argument('-o', '--output', help='Output file for JSON report')
    parser.add_argument('-s', '--silent', action='store_true', 
                       help='Silent mode (no console output)')
    
    args = parser.parse_args()
    
    # التحقق من وجود المسار
    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[-] Error: Target path does not exist: {args.target}")
        sys.exit(1)
    
    # تشغيل الإطار
    framework = SecretExploitationFramework(str(target_path), silent_mode=args.silent)
    
    try:
        report = framework.run()
        
        # حفظ التقرير إذا طُلب
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report)
            if not args.silent:
                print(f"\n[+] Full report saved to: {args.output}")
        else:
            # طباعة التقرير إذا لم يُحدد ملف إخراج
            if not args.silent:
                print("\n" + "="*60)
                print("FULL REPORT (JSON)")
                print("="*60)
                print(report)
    
    except KeyboardInterrupt:
        print("\n[-] Interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"[-] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

