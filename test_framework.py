"""
سكريبت اختبار الإطار - Test Script
لاختبار الإطار على بيانات تجريبية
"""

import os
import sys
from pathlib import Path
from main import SecretExploitationFramework


def create_test_environment():
    """إنشاء بيئة اختبار مع بيانات تجريبية"""
    test_dir = Path("test_target")
    test_dir.mkdir(exist_ok=True)
    
    # إنشاء ملف .env تجريبي
    env_file = test_dir / ".env"
    env_content = """# Test environment file
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
OAUTH_TOKEN=ya29.a0AfH6SMBxExampleTokenHere
JWT_TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
SESSION_TOKEN=abc123def456ghi789jkl012mno345pqr678stu901vwx234yz
"""
    env_file.write_text(env_content, encoding='utf-8')
    
    # إنشاء ملف config.js تجريبي
    config_file = test_dir / "config.js"
    config_content = """// Test configuration
const config = {
  oauth: {
    accessToken: 'ya29.a0AfH6SMBxExampleTokenHere',
    refreshToken: '1//0gExampleRefreshTokenHere'
  },
  apiKeys: {
    aws: {
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
    }
  },
  jwt: {
    token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
  }
};
"""
    config_file.write_text(config_content, encoding='utf-8')
    
    # إنشاء ملف log تجريبي
    log_file = test_dir / "error.log"
    log_content = """[ERROR] Authentication failed
Token: ya29.a0AfH6SMBxExampleTokenHere
Session: abc123def456ghi789jkl012mno345pqr678stu901vwx234yz
"""
    log_file.write_text(log_content, encoding='utf-8')
    
    return test_dir


def main():
    """تشغيل الاختبار"""
    print("="*60)
    print("SECRET EXPLOITATION FRAMEWORK - TEST")
    print("="*60)
    
    # إنشاء بيئة اختبار
    print("\n[+] Creating test environment...")
    test_dir = create_test_environment()
    print(f"[+] Test directory created: {test_dir}")
    
    # تشغيل الإطار
    print("\n[+] Running framework...")
    framework = SecretExploitationFramework(str(test_dir), silent_mode=False)
    
    try:
        report = framework.run()
        
        # حفظ التقرير
        output_file = "test_report.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"\n[+] Test report saved to: {output_file}")
        
        print("\n[+] Test completed successfully!")
        
    except Exception as e:
        print(f"\n[-] Test failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

