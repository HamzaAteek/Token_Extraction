"""
ماسح الأسرار - Scanner Module
يقوم بفحص المستودعات والملفات واليوميات للبحث عن الأسرار المسربة
"""

import os
import re
import json
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime


class GitScanner:
    """ماسح Git - يفحص تاريخ الـ commits والملفات المحذوفة"""
    
    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)
        self.secrets_found = []
    
    def scan_commit_history(self) -> List[Dict]:
        """فحص تاريخ الـ commits للبحث عن أسرار محذوفة"""
        # محاكاة فحص Git history (في الإنتاج سيستخدم git log)
        results = []
        
        if not self.repo_path.exists():
            return results
        
        # فحص ملفات .git/logs
        git_logs_path = self.repo_path / ".git" / "logs"
        if git_logs_path.exists():
            for log_file in git_logs_path.rglob("*"):
                if log_file.is_file():
                    try:
                        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            results.append({
                                'source': 'git_commit_history',
                                'file': str(log_file.relative_to(self.repo_path)),
                                'content': content[:500],  # أول 500 حرف
                                'timestamp': datetime.now().isoformat()
                            })
                    except:
                        pass
        
        return results
    
    def scan_repo_files(self) -> List[Dict]:
        """فحص جميع الملفات في المستودع"""
        results = []
        
        if not self.repo_path.exists():
            return results
        
        # ملفات مهمة للفحص
        important_patterns = [
            '*.env*', '*.config*', '*.yaml', '*.yml', '*.json',
            '*.js', '*.ts', '*.py', '*.php', '*.go', '*.ini'
        ]
        
        for pattern in important_patterns:
            for file_path in self.repo_path.rglob(pattern):
                if file_path.is_file() and '.git' not in str(file_path):
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            results.append({
                                'source': 'git_repository',
                                'file': str(file_path.relative_to(self.repo_path)),
                                'content': content,
                                'timestamp': datetime.now().isoformat()
                            })
                    except:
                        pass
        
        return results


class SourceCodeScanner:
    """ماسح الكود المصدري - يفحص ملفات الكود والإعدادات"""
    
    def __init__(self, scan_path: str):
        self.scan_path = Path(scan_path)
        self.target_extensions = ['.js', '.ts', '.py', '.php', '.go', '.java', '.rb']
        self.config_files = ['.env', '.yaml', '.yml', '.json', '.ini', '.conf', '.config']
    
    def scan(self) -> List[Dict]:
        """فحص الكود المصدري"""
        results = []
        
        if not self.scan_path.exists():
            return results
        
        # فحص ملفات الكود
        for ext in self.target_extensions:
            for file_path in self.scan_path.rglob(f'*{ext}'):
                if file_path.is_file():
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            results.append({
                                'source': 'source_code',
                                'file': str(file_path),
                                'content': content,
                                'timestamp': datetime.now().isoformat()
                            })
                    except:
                        pass
        
        # فحص ملفات الإعدادات
        for config_name in self.config_files:
            for file_path in self.scan_path.rglob(f'*{config_name}*'):
                if file_path.is_file():
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            results.append({
                                'source': 'configuration',
                                'file': str(file_path),
                                'content': content,
                                'timestamp': datetime.now().isoformat()
                            })
                    except:
                        pass
        
        return results


class LogScanner:
    """ماسح اليوميات - يفحص ملفات الـ logs وstack traces"""
    
    def __init__(self, scan_path: str):
        self.scan_path = Path(scan_path)
        self.log_patterns = ['*.log', '*.txt', '*error*', '*debug*', '*trace*']
    
    def scan(self) -> List[Dict]:
        """فحص ملفات اليوميات"""
        results = []
        
        if not self.scan_path.exists():
            return results
        
        for pattern in self.log_patterns:
            for file_path in self.scan_path.rglob(pattern):
                if file_path.is_file():
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            # البحث عن stack traces و error messages
                            if any(keyword in content.lower() for keyword in 
                                   ['error', 'exception', 'traceback', 'token', 'auth']):
                                results.append({
                                    'source': 'log_file',
                                    'file': str(file_path),
                                    'content': content,
                                    'timestamp': datetime.now().isoformat()
                                })
                    except:
                        pass
        
        return results


class HTTPArtifactScanner:
    """ماسح HTTP - يفحص ملفات HTTP dumps وtraffic captures"""
    
    def __init__(self, scan_path: str):
        self.scan_path = Path(scan_path)
    
    def scan(self) -> List[Dict]:
        """فحص ملفات HTTP artifacts"""
        results = []
        
        if not self.scan_path.exists():
            return results
        
        # البحث عن ملفات HTTP dumps
        http_patterns = ['*.har', '*.pcap', '*http*', '*request*', '*response*']
        
        for pattern in http_patterns:
            for file_path in self.scan_path.rglob(pattern):
                if file_path.is_file():
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            # البحث عن headers مهمة
                            if any(header in content for header in 
                                   ['Authorization:', 'Bearer', 'Cookie:', 'X-Auth-Token']):
                                results.append({
                                    'source': 'http_artifact',
                                    'file': str(file_path),
                                    'content': content,
                                    'timestamp': datetime.now().isoformat()
                                })
                    except:
                        pass
        
        return results


class MasterScanner:
    """الماسح الرئيسي - يجمع جميع الماسحات"""
    
    def __init__(self, target_path: str):
        self.target_path = target_path
        self.git_scanner = GitScanner(target_path)
        self.source_scanner = SourceCodeScanner(target_path)
        self.log_scanner = LogScanner(target_path)
        self.http_scanner = HTTPArtifactScanner(target_path)
    
    def scan_all(self) -> List[Dict]:
        """تنفيذ فحص شامل لجميع المصادر"""
        all_results = []
        
        # فحص Git
        all_results.extend(self.git_scanner.scan_commit_history())
        all_results.extend(self.git_scanner.scan_repo_files())
        
        # فحص الكود المصدري
        all_results.extend(self.source_scanner.scan())
        
        # فحص اليوميات
        all_results.extend(self.log_scanner.scan())
        
        # فحص HTTP artifacts
        all_results.extend(self.http_scanner.scan())
        
        return all_results

